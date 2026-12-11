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
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

func linkedSubmodelValueUpdateError(err error, raw string) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return nil
	}
	switch pg.Message {
	case "ENFORCEMENT-LINKEDVALUE-MISSING":
		return common.NewErrNotFound("SMREPO-UPDSM-ABACNOTFOUND existing submodel was not found")
	case "ENFORCEMENT-LINKEDVALUE-UNKNOWN":
		return common.NewErrNotFound("SMREPO-UPDVALONLY-NOTFOUND Submodel-Element ID-Short: " + pg.Detail)
	case "ENFORCEMENT-LINKEDVALUE-INPUT":
		return linkedValueOnlyScalarError(raw, pg.Detail)
	default:
		return nil
	}
}

func linkedValueOnlyScalarError(raw, diagnostic string) error {
	var invalid struct {
		Field string `json:"field"`
		Type  int    `json:"type"`
	}
	if err := json.Unmarshal([]byte(diagnostic), &invalid); err != nil {
		return nil
	}
	var encoded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &encoded); err != nil {
		return nil
	}
	value, ok := encoded[invalid.Field]
	if !ok {
		return nil
	}
	return linkedValueScalarDecodeError(invalid.Field, invalid.Type, value)
}

func linkedValueScalarDecodeError(path string, valueType int, value json.RawMessage) error {
	kind := types.DataTypeDefXSDString
	if valueType == 2 {
		kind = types.DataTypeDefXSDBoolean
	}
	_, err := gen.DecodeSubmodelValueOnly(map[string]json.RawMessage{path: value},
		map[string]*gen.ValueOnlySchemaNode{path: {IDShortPath: path, ModelType: types.ModelTypeProperty, ValueType: kind}})
	if err == nil {
		return nil
	}
	return common.NewErrBadRequest("SMREPO-UPDVALONLY-DECODE " + err.Error())
}

func linkedPropertyPointRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return requestEnvelope{}, false
	}
	req, representation, ok := linkedSubmodelPath(op.Method, op.Path)
	return req, ok && common.IsConcreteIDShortPath(req.ElementPath) &&
		string(representation) == "submodel-elements/"+req.ElementPath+"/$value"
}

// MapLinkedPropertyPointError keeps the ordinary linked ValueOnly error contract.
func MapLinkedPropertyPointError(err error, path string, raw json.RawMessage) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return err
	}
	switch pg.Message {
	case "ENFORCEMENT-LINKEDPOINT-MISSING":
		return common.NewErrNotFound("SMREPO-UPDSME-NOTFOUND Submodel-Element ID-Short: " + path)
	case "ENFORCEMENT-LINKEDPOINT-TYPE":
		return common.NewErrServiceUnavailable("SMREPO-PROTECTEDPATCH-TYPE unsupported Property type for this profile")
	case "ENFORCEMENT-LINKEDPOINT-INPUT":
		valueType, convertErr := strconv.Atoi(pg.Detail)
		if convertErr == nil {
			if invalid := linkedValueScalarDecodeError(path, valueType, raw); invalid != nil {
				return invalid
			}
		}
		return common.NewErrBadRequest("SMREPO-PROTECTEDPATCH-VALUE invalid scalar for the stored Property type")
	default:
		return err
	}
}
