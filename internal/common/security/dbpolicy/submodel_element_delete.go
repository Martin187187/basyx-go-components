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

package dbpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

func submodelElementDeleteRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodDelete {
		return requestEnvelope{}, false
	}
	const item = "/submodel-elements/"
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		req, suffix, matched := linkedSubmodelPath(op.Method, op.Path)
		return req, matched && common.IsConcreteIDShortPath(req.ElementPath) && string(suffix) == "submodel-elements/"+req.ElementPath
	}
	address, ok := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !ok {
		return requestEnvelope{}, false
	}
	raw, element, ok := strings.Cut(address, item)
	if !ok || !common.IsConcreteIDShortPath(element) {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(raw)
	if err != nil || !common.MatchesResourcePath(op.Path, SubmodelCollection+"/", id, item+element) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, ElementPath: element}, true
}

// HasSubmodelElementDeleteGrant checks EDITOR or OWNER authority over the addressed element's parent.
func (w *Writer) HasSubmodelElementDeleteGrant(ctx context.Context) (bool, error) {
	req, ok := submodelElementDeleteRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.submodel_element_delete_admission")
}

// DeleteSubmodelElement deletes the signed element and its subtree under the parent Submodel validator.
func (w *Writer) DeleteSubmodelElement(ctx context.Context, shell, id, path string) error {
	req, ok := submodelElementDeleteRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != id || req.ElementPath != path {
		return common.NewErrDenied("SMREPO-DELSMEBPATH-TARGET verified Submodel element target required")
	}
	digest := sha256.Sum256(nil)
	req.MutationHash = hex.EncodeToString(digest[:])
	for attempt := 0; ; attempt++ {
		err := w.deleteSubmodelElement(ctx, req)
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return err
		}
	}
}

func (w *Writer) deleteSubmodelElement(ctx context.Context, req requestEnvelope) error {
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindSubmodel, req.Identifier)
	return conditional.CommitProtectedDelete(ctx, tx, target, func(remove bool) (int64, error) {
		q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_submodel_element", remove)).Prepared(true).ToSQL()
		if err != nil {
			return 0, fmt.Errorf("SMREPO-DELSMEBPATH-QUERY: %w", err)
		}
		var revision int64
		if err := tx.QueryRowContext(ctx, q, args...).Scan(&revision); err != nil {
			return 0, submodelElementDeleteError(req.ElementPath, err)
		}
		return revision, nil
	})
}

func submodelElementDeleteError(path string, err error) error {
	switch {
	case LinkedSubmodelWriteFailure(err) != "":
		return err
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("SMREPO-DELSMEBPATH-NOTFOUND Submodel-Element ID-Short: " + path)
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("SMREPO-DELSMEBPATH-ABACDENIED Deleting this submodel element is not allowed")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("SMREPO-DELSMEBPATH-PROFILE deletion requires a qualified element tree, list position and recording profile")
	default:
		return fmt.Errorf("SMREPO-DELSMEBPATH-EXEC: %w", err)
	}
}
