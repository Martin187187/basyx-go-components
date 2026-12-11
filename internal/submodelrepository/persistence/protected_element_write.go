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
	"net/http"
	"strings"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
)

// NamedElementWriteAdmission supplies the scoped check for the full addressed element PUT or PATCH.
func (s *SubmodelDatabase) NamedElementWriteAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasNamedElementWriteGrant
}

// MutateProtectedNamedElement applies and verifies the signed addressed element operation.
func (s *SubmodelDatabase) MutateProtectedNamedElement(ctx context.Context, shell, identifier, element, method string,
	model types.ISubmodelElement,
) (bool, error) {
	if s.protectedWriter == nil || history.MutationRecordingEnabled() {
		return false, common.NewErrServiceUnavailable("SMREPO-WRITESME-RECORDING a qualified protected element writer is required")
	}
	if _, collection := model.(types.ISubmodelElementCollection); collection {
		errorScope := "SMREPO-UPDSME"
		if method == http.MethodPut {
			errorScope = "SMREPO-PUTSME"
		}
		if err := requireChildSubmodelElementIDShorts(model, errorScope); err != nil {
			return false, err
		}
	}
	doc, err := jsonization.ToJsonable(model)
	if err != nil {
		return false, common.NewErrBadRequest("SMREPO-WRITESME-MODEL " + err.Error())
	}
	existed, err := s.protectedWriter.MutateNamedElement(ctx, shell, identifier, element, method,
		doc, string(gen.NormalizeVerificationMode(s.verificationMode)))
	if err == nil && method == http.MethodPut && !existed {
		label := element[strings.LastIndex(element, ".")+1:]
		model.SetIDShort(&label)
	}
	return existed, err
}
