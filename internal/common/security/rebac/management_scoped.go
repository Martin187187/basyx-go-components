/*******************************************************************************
* Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
*
* Permission is hereby granted, free of charge, to any person obtaining
* a copy of this software and associated documentation files (the
* "Software"), to deal in the Software without restriction, including
* without limitation the rights to use, copy, modify, merge, publish,
* distribute, sublicense, and/or sell copies of the Software, and to
* permit persons to whom the Software is furnished to do so, subject to
* the following conditions:
*
* The above copyright notice and this permission notice shall be
* included in all copies or substantial portions of the Software.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
* EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
* NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
* LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
* OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
* WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*
* SPDX-License-Identifier: MIT
******************************************************************************/

package rebac

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/go-chi/chi/v5"
)

// ManagementIntent binds validated user input and the deployment's administrator policy to the request.
type ManagementIntent struct {
	AdminKeys []string          `json:"adminKeys"`
	IfMatch   string            `json:"ifMatch,omitempty"`
	Entries   []ManagementGrant `json:"entries"`
	Invalid   bool              `json:"invalid,omitempty"`
}

// ManagementGrant is the validated direct grant submitted to the fixed management operation.
type ManagementGrant struct {
	Relation    string `json:"relation"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	SubjectType string `json:"subjectType"`
	Key         string `json:"key"`
}

// ManagementBinder creates the signed transaction for one concrete Submodel management request.
type ManagementBinder interface {
	BeginManagement(context.Context, string, ManagementIntent) (*sql.Tx, error)
}

// SetManagementBinder installs the bounded management operations before the router starts.
func (r *Runtime) SetManagementBinder(b ManagementBinder) {
	if r != nil {
		r.Coordinator.manager = b
	}
}

func (c *Coordinator) guardedManagementRoute(route managementRoute) http.HandlerFunc {
	if c.manager == nil {
		return route.handler
	}
	switch route.pattern {
	case "/submodels/{submodelIdentifier}/$access", "/submodels/{submodelIdentifier}/$access/grants":
		return func(w http.ResponseWriter, r *http.Request) { c.handleScopedManagement(w, r, paramSubmodel, false) }
	case managementRoot + "/admin/owners/{" + paramObjectType + "}/{" + paramIdentifier + "}":
		return func(w http.ResponseWriter, r *http.Request) {
			if chi.URLParam(r, paramObjectType) != TypeSubmodel {
				writeUnavailable(w, r, errors.New("REBAC-MANAGER-SHAPE unsupported owner target"))
				return
			}
			c.handleScopedManagement(w, r, paramIdentifier, true)
		}
	case managementRoot + "/principal":
		return route.handler
	default:
		return func(w http.ResponseWriter, r *http.Request) {
			writeUnavailable(w, r, errors.New("REBAC-MANAGER-ROUTE unqualified management operation"))
		}
	}
}

func scopedInputs(r *http.Request, principal Principal, owners bool) (ManagementIntent, error) {
	result := ManagementIntent{Entries: []ManagementGrant{}, IfMatch: strings.TrimSpace(r.Header.Get("If-Match"))}
	if r.Method == http.MethodGet {
		return result, nil
	}
	request := accessRequest{principal: principal, target: accessTarget{kind: KindSubmodel}}
	grants, err := scopedRequestGrants(r, request, owners)
	if err != nil {
		return result, err
	}
	for _, g := range grants {
		result.Entries = append(result.Entries, ManagementGrant{Relation: g.Relation, Issuer: g.SubjectIssuer, Subject: g.SubjectName, SubjectType: g.SubjectType, Key: g.SubjectKey})
	}
	return result, nil
}

func scopedRequestGrants(r *http.Request, request accessRequest, owners bool) ([]Grant, error) {
	if !owners {
		var body grantsDocument
		if err := decodeBody(r, &body); err != nil {
			return nil, err
		}
		return buildGrants(request, body.Grants)
	}
	var body ownersDocument
	if err := decodeBody(r, &body); err != nil {
		return nil, err
	}
	grants := make([]Grant, 0, len(body.Owners))
	for _, input := range body.Owners {
		input.Relation = RelationOwner
		grant, err := buildGrant(request, input)
		if err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, nil
}

type managedResponse struct {
	Status   int            `json:"status"`
	ETag     string         `json:"etag"`
	Document accessDocument `json:"document"`
	Event    *AuditEvent    `json:"event"`
}

func (c *Coordinator) handleScopedManagement(w http.ResponseWriter, r *http.Request, param string, owners bool) {
	principal, ok := c.managementPrincipal(w, r)
	if !ok {
		return
	}
	id, err := common.DecodeAPIIdentifier(chi.URLParam(r, param))
	if err != nil {
		writeNotFound(w)
		return
	}
	intent, inputErr := scopedInputs(r, principal, owners)
	intent.Invalid = inputErr != nil
	result, err := c.managedTransaction(r.Context(), id, intent)
	if err != nil {
		writeUnavailable(w, r, err)
		return
	}
	if err := managementResultError(result.Status, inputErr); err != nil {
		writeManagementError(w, r, err)
		return
	}
	w.Header().Set("ETag", result.ETag)
	writeJSON(w, http.StatusOK, result.Document)
}

func managementResultError(status int, inputErr error) error {
	switch status {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return errTargetGone
	case http.StatusPreconditionRequired:
		return errPreconditionRequired
	case http.StatusPreconditionFailed:
		return errPreconditionFailed
	case http.StatusConflict:
		return common.NewErrConflict("REBAC-PUTGRANTS-LASTOWNER removing the last owner requires an administrator")
	case http.StatusBadRequest:
		if inputErr != nil {
			return inputErr
		}
		return common.NewErrBadRequest("REBAC-MANAGER-INPUT invalid grant specification")
	default:
		return common.NewErrServiceUnavailable("REBAC-MANAGER-POLICY scoped administrator policy unavailable")
	}
}

func (c *Coordinator) managedTransaction(ctx context.Context, id string, intent ManagementIntent) (managedResponse, error) {
	var result managedResponse
	tx, err := c.manager.BeginManagement(ctx, id, intent)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()
	var raw []byte
	_, err = queryRowDataset(ctx, tx, "REBAC-MANAGER-OPERATION", dialect.Select(goqu.Func("basyx_enforcement.manage_submodel")), &raw)
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		return result, err
	}
	if result.Status != http.StatusOK {
		return result, nil
	}
	if result.Event != nil {
		if err := c.completeScopedEvent(ctx, tx, *result.Event); err != nil {
			return result, err
		}
	}
	return result, tx.Commit()
}
