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
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

func protectedLinkedSubmodelWrite(ctx context.Context, operation, shellToken, submodelToken string,
	write func() (gen.ImplResponse, error),
) (gen.ImplResponse, error) {
	shell, target, rejection, ok := decodeAASAndSubmodelIdentifiers(shellToken, submodelToken, operation)
	if !ok {
		return rejection, nil
	}
	response, err := write()
	switch dbpolicy.LinkedSubmodelWriteFailure(err) {
	case dbpolicy.LinkedShellHidden:
		if _, denied, authorized := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !authorized {
			return denied, nil
		}
		return linkedShellNotFound(shell, operation), nil
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation), nil
	default:
		return response, err
	}
}

func protectedLinkedSubmodelDeleteResponse(ctx context.Context, operation, shell, target string, err error) gen.ImplResponse {
	switch dbpolicy.LinkedSubmodelWriteFailure(err) {
	case dbpolicy.LinkedShellHidden:
		if _, denied, authorized := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumUPDATE); !authorized {
			return denied
		}
		err = dbpolicy.LinkedDeleteShellNotFound(shell, err)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation)
	}
	switch {
	case err == nil:
		return gen.Response(http.StatusNoContent, nil)
	case common.IsErrDenied(err):
		return newAPIErrorResponse(err, http.StatusForbidden, operation, "Forbidden")
	case common.IsErrNotFound(err):
		return newAPIErrorResponse(err, http.StatusNotFound, operation, "SubmodelNotFound")
	case common.IsErrServiceUnavailable(err):
		return newAPIErrorResponse(err, http.StatusServiceUnavailable, operation, "DeleteSubmodel")
	default:
		return newAPIErrorResponse(err, http.StatusInternalServerError, operation, "DeleteSubmodel")
	}
}
