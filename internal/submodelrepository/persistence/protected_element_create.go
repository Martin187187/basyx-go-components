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

package persistence

import (
	"context"
	"encoding/json"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
)

// ElementAppendAdmission supplies the writer's scoped check for Submodel element POST.
func (s *SubmodelDatabase) ElementAppendAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasSubmodelElementAppendGrant
}

func (s *SubmodelDatabase) addProtectedSubmodelElement(ctx context.Context, id, parent string, element types.ISubmodelElement) (string, error) {
	const code = "SMREPO-ADDSME"
	if s.protectedWriter == nil || history.MutationRecordingEnabled() {
		return "", common.NewErrServiceUnavailable(code + "-PROFILE a qualified writer and recording profile are required")
	}
	property, ok := element.(types.IProperty)
	if !ok || (property.ValueType() != types.DataTypeDefXSDString && property.ValueType() != types.DataTypeDefXSDBoolean) {
		return "", common.NewErrServiceUnavailable(code + "-SHAPE unsupported Property for the protected CREATE profile")
	}
	body, err := jsonization.ToJsonable(property)
	if err != nil {
		return "", common.NewErrBadRequest(code + "-MODEL " + err.Error())
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", common.NewErrBadRequest(code + "-ENCODE " + err.Error())
	}
	path, err := s.protectedWriter.AppendSubmodelElement(ctx, id, parent, raw)
	return path, protectedElementAppendError(err, id, parent)
}

func protectedElementAppendError(err error, id, parent string) error {
	code := "SMREPO-ADDSME"
	if parent != "" {
		code = "SMREPO-ADDSMEBYPATH"
	}
	switch {
	case err == nil:
		return nil
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("SMREPO-ADDSME-SHAPE unsupported Property or policy for protected CREATE")
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("SMREPO-ADDSME-ABACDENIED create denied under the active policy")
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound(code + "-SMNOTFOUND Submodel with ID '" + id + "' not found")
	case common.IsPostgresErrorCode(err, "BX404"):
		return newSubmodelElementParentNotFoundError(parent)
	case common.IsPostgresErrorCode(err, "BX400"):
		return newSubmodelElementParentTypeError()
	case common.IsPostgresErrorCode(err, "23505"):
		return common.NewErrConflict(code + "-COLLISION Duplicate submodel element idShort")
	case common.IsPostgresErrorCode(err, "22023"):
		return common.NewErrBadRequest("SMREPO-ADDSME-VALUE malformed Property value")
	default:
		return err
	}
}
