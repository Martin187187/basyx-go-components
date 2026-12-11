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

package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

func (s *SubmodelRepositoryAPIAPIService) prepareProtectedOperation(ctx context.Context, encoded, path, timeoutText, operation string) (
	preparedOperationDelegation, gen.ImplResponse, error,
) {
	identifier, response, ok := decodeSubmodelIdentifierOrAPIError(encoded, operation)
	if !ok {
		return preparedOperationDelegation{}, response, nil
	}
	raw, revision, err := s.submodelBackend.ReadProtectedOperationDispatch(ctx, identifier, path)
	if err != nil {
		return protectedOperationFailure(err, operation)
	}
	var document map[string]any
	if err := common.DecodeJSONPreservingNumbers(raw, &document); err != nil {
		return protectedOperationFailure(fmt.Errorf("SMREPO-OPERATION-DOCUMENT: %w", err), operation)
	}
	element, err := jsonization.SubmodelElementFromJsonable(document)
	if err != nil {
		return protectedOperationFailure(common.NewErrServiceUnavailable("SMREPO-OPERATION-DOCUMENT invalid stored operation configuration"), operation)
	}
	destination, err := resolveDelegationURL(element)
	if err != nil {
		return preparedOperationDelegation{}, newAPIErrorResponse(err, http.StatusNotImplemented, operation, "OperationDelegationMissing"), nil
	}
	timeout, err := parseDelegationTimeout(timeoutText)
	if err != nil {
		return preparedOperationDelegation{}, newAPIErrorResponse(err, http.StatusBadRequest, operation, "InvalidClientTimeoutDuration"), nil
	}
	if err = conditional.VerifyObservedTarget(ctx, conditional.Ref(conditional.KindSubmodel, identifier), revision); err != nil {
		return preparedOperationDelegation{}, newAPIErrorResponse(err, http.StatusInternalServerError, operation, "Precondition"), nil
	}
	return preparedOperationDelegation{
		decodedSubmodelIdentifier: identifier, element: element, delegationURL: destination, timeout: timeout,
		protectedDigest: sha256.Sum256(raw), resourceRevision: revision,
	}, gen.ImplResponse{}, nil
}

func (s *SubmodelRepositoryAPIAPIService) checkProtectedDispatch(ctx context.Context, prepared preparedOperationDelegation, path string) error {
	if !s.submodelBackend.UsesProtectedReader() {
		return nil
	}
	raw, revision, err := s.submodelBackend.ReadProtectedOperationDispatch(ctx, prepared.decodedSubmodelIdentifier, path)
	if err != nil {
		return err
	}
	if revision != prepared.resourceRevision || sha256.Sum256(raw) != prepared.protectedDigest {
		return common.NewErrDenied("SMREPO-OPERATION-DISPATCH-CHANGED operation changed before dispatch")
	}
	return nil
}

func protectedOperationFailure(err error, operation string) (preparedOperationDelegation, gen.ImplResponse, error) {
	var blank preparedOperationDelegation
	switch {
	case dbpolicy.LinkedSubmodelWriteFailure(err) != "":
		return blank, gen.ImplResponse{}, err
	case common.IsErrNotFound(err):
		return blank, newAPIErrorResponse(err, http.StatusNotFound, operation, "SubmodelElementNotFound"), nil
	case common.IsErrDenied(err):
		return blank, newAPIErrorResponse(err, http.StatusForbidden, operation, "GetSubmodelElement"), nil
	case common.IsErrMethodNotAllowed(err):
		failure := common.NewErrBadRequest("invoke is only valid for Operation submodel elements")
		return blank, newAPIErrorResponse(failure, http.StatusMethodNotAllowed, operation, "InvokeOnlyValidForOperation"), nil
	case common.IsErrServiceUnavailable(err):
		return blank, newAPIErrorResponse(err, http.StatusServiceUnavailable, operation, "GetSubmodelElement"), nil
	default:
		return blank, newAPIErrorResponse(err, http.StatusInternalServerError, operation, "GetSubmodelElement"), nil
	}
}
