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

package aasregistryapi

import (
	"context"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

const putShellDescriptorOperation = "PutAssetAdministrationShellDescriptorById"

func (s *AssetAdministrationShellRegistryAPIAPIService) putProtectedShellDescriptor(ctx context.Context, descriptor model.AssetAdministrationShellDescriptor) (model.ImplResponse, error) {
	stored, created, err := s.aasRegistryBackend.PutProtectedShellDescriptor(ctx, descriptor)
	if err != nil {
		return shellDescriptorPutResponse(err)
	}
	if !created {
		return model.Response(http.StatusNoContent, nil), nil
	}
	document, err := stored.ToJsonable()
	if err != nil {
		return common.NewErrorResponse(err, http.StatusInternalServerError, componentName, putShellDescriptorOperation, "Unhandled-ToJsonable"), err
	}
	return model.Response(http.StatusCreated, document), nil
}

func shellDescriptorPutResponse(err error) (model.ImplResponse, error) {
	if dbpolicy.IsShellDescriptorPutCreationDenied(err) {
		return common.NewErrorResponse(err, http.StatusForbidden, componentName, "InsertAdministrationShellDescriptor", "DENIED"), nil
	}
	var status int
	var step string
	switch {
	case common.IsErrDenied(err):
		status, step = http.StatusForbidden, "DENIED"
	case common.IsErrBadRequest(err):
		status, step = http.StatusBadRequest, "BadRequest"
	case common.IsErrServiceUnavailable(err):
		status, step = http.StatusServiceUnavailable, "Unavailable"
	case conditional.IsPreconditionFailed(err):
		status, step = http.StatusPreconditionFailed, "PreconditionFailed"
	case conditional.IsPreconditionRequired(err):
		status, step = http.StatusPreconditionRequired, "PreconditionRequired"
	default:
		return common.NewErrorResponse(err, http.StatusInternalServerError, componentName, putShellDescriptorOperation, "Unhandled-Replace"), err
	}
	return common.NewErrorResponse(err, status, componentName, putShellDescriptorOperation, step), nil
}
