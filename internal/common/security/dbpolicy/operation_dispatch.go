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
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

func operationDispatchRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok {
		return requestEnvelope{}, false
	}
	base, ok := operationDispatchBase(op.Method, op.Path)
	if !ok {
		return requestEnvelope{}, false
	}
	if strings.HasPrefix(base, "/shells/") {
		req, representation, ok := linkedSubmodelPath(op.Method, base)
		req.Path = op.Path
		return req, ok && common.IsConcreteIDShortPath(req.ElementPath) && string(representation) == "submodel-elements/"+req.ElementPath
	}
	address, ok := strings.CutPrefix(base, "/submodels/")
	rawIdentifier, element, addressed := strings.Cut(address, "/submodel-elements/")
	identifier, err := common.DecodeAPIIdentifier(rawIdentifier)
	if !ok || !addressed || err != nil || !common.IsConcreteIDShortPath(element) ||
		!common.MatchesResourcePath(base, "/submodels/", identifier, "/submodel-elements/"+element) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier, ElementPath: element}, true
}

func operationDispatchBase(method, path string) (string, bool) {
	part := strings.TrimSuffix(path, "/$value")
	switch method {
	case http.MethodPost:
		if base, ok := strings.CutSuffix(part, "/invoke"); ok {
			return base, true
		}
		return strings.CutSuffix(part, "/invoke-async")
	case http.MethodGet:
		start, handle, ok := strings.Cut(part, "/operation-results/")
		if !ok && part == path {
			start, handle, ok = strings.Cut(part, "/operation-status/")
		}
		return start, ok && handle != "" && len(handle) <= 256 && !strings.Contains(handle, "/")
	default:
		return "", false
	}
}

type operationDispatchBinding struct {
	disposition string
	document    []byte
	revision    sql.NullInt64
}

func (r *Reader) operationDispatch(ctx context.Context, primary *sql.DB, req requestEnvelope, admission bool) (operationDispatchBinding, error) {
	var binding operationDispatchBinding
	if r.standby {
		return binding, common.NewErrServiceUnavailable("SMREPO-OPERATION-PRIMARY operation dispatch requires an authoritative reader")
	}
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.operation_dispatch", admission)).
		Select("disposition", "document", "resource_revision").Prepared(true).ToSQL()
	if err != nil {
		return binding, fmt.Errorf("SMREPO-OPERATION-QUERY: %w", err)
	}
	err = r.read(ctx, primary, req, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, query, args...).Scan(&binding.disposition, &binding.document, &binding.revision)
	})
	return binding, err
}

// HasOperationDispatchGrant admits EXECUTE relationships on the addressed path.
func (r *Reader) HasOperationDispatchGrant(ctx context.Context, primary *sql.DB) (bool, error) {
	req, ok := operationDispatchRequest(ctx)
	if !ok {
		return false, nil
	}
	binding, err := r.operationDispatch(ctx, primary, req, true)
	return binding.disposition == "relationship", err
}

// ReadOperationDispatch verifies EXECUTE and returns the configuration needed for the action.
func (r *Reader) ReadOperationDispatch(ctx context.Context, primary *sql.DB, identifier, element string) (json.RawMessage, int64, error) {
	req, ok := operationDispatchRequest(ctx)
	if !ok || req.Identifier != identifier || req.ElementPath != element {
		return nil, 0, common.NewErrDenied("SMREPO-OPERATION-BIND verified operation target required")
	}
	binding, err := r.operationDispatch(ctx, primary, req, false)
	if err != nil {
		if common.IsPostgresErrorCode(err, "0A000") {
			return nil, 0, common.NewErrServiceUnavailable("SMREPO-OPERATION-PROFILE this stored operation requires qualification")
		}
		if common.IsPostgresErrorCode(err, "42501") {
			return nil, 0, common.NewErrDenied("SMREPO-OPERATION-DENIED executing this operation is not allowed")
		}
		return nil, 0, fmt.Errorf("SMREPO-OPERATION-READ: %w", err)
	}
	return qualifiedOperationDispatch(req, binding)
}

func qualifiedOperationDispatch(req requestEnvelope, binding operationDispatchBinding) (json.RawMessage, int64, error) {
	switch binding.disposition {
	case "qualified":
		if binding.revision.Valid && len(binding.document) != 0 {
			return binding.document, binding.revision.Int64, nil
		}
	case "missing":
		return nil, 0, common.NewErrNotFound(fmt.Sprintf("SubmodelElement with idShort or path '%s' not found in submodel '%s'", req.ElementPath, req.Identifier))
	case "denied":
		return nil, 0, common.NewErrDenied("SMREPO-OPERATION-DENIED executing this operation is not allowed")
	case "wrong_element":
		return nil, 0, common.NewErrMethodNotAllowed("invoke is only valid for Operation submodel elements")
	case "unqualified":
		return nil, 0, common.NewErrServiceUnavailable("SMREPO-OPERATION-PROFILE this stored operation requires qualification")
	}
	return nil, 0, fmt.Errorf("SMREPO-OPERATION-DISPOSITION invalid result %q", binding.disposition)
}
