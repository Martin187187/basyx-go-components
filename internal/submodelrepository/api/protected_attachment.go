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
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	submodelelements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	openapi "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *SubmodelRepositoryAPIAPIService) getProtectedFileAttachment(ctx context.Context, identifier, elementPath string) gen.ImplResponse {
	const operation = "GetFileByPathSubmodelRepo"
	attachment, err := s.submodelBackend.ReadProtectedAttachment(ctx, identifier, elementPath)
	if err != nil {
		return protectedAttachmentError(ctx, err)
	}
	switch attachment.Disposition {
	case "download":
		return gen.Response(http.StatusOK, openapi.FileDownload{
			Content: attachment.Content, ContentType: attachment.ContentType.String,
			Filename: submodelelements.ResolveDownloadFileName(attachment.Name, attachment.Value, elementPath),
		})
	case "redirect":
		return gen.Response(http.StatusFound, openapi.Redirect{Location: attachment.Value.String})
	case "element_missing":
		missing := common.NewErrNotFound(fmt.Sprintf("SubmodelElement with idShort or path '%s' not found in submodel '%s'", elementPath, identifier))
		return newAPIErrorResponse(missing, http.StatusNotFound, operation, "SubmodelElementNotFound")
	case "not_file":
		err := common.NewErrMethodNotAllowed("SMREPO-GETFILEBYPATH-NOTFILE Submodel element is not of type File")
		return newAPIErrorResponse(err, http.StatusMethodNotAllowed, operation, "MethodNotAllowed")
	case "empty_value":
		err := common.NewErrNotFound("SMREPO-GETFILEBYPATH-EMPTYURL File URL is empty")
		return newAPIErrorResponse(err, http.StatusNotFound, operation, "EmptyFileUrl")
	case "file_missing":
		err := common.NewErrNotFound("SMREPO-DOWNLOADATTACHMENT-NODATA attachment content not found")
		return newAPIErrorResponse(err, http.StatusNotFound, operation, "FileNotFound")
	default:
		return protectedAttachmentError(ctx, fmt.Errorf("SMREPO-GETFILEBYPATH-RESULT unexpected attachment disposition %q", attachment.Disposition))
	}
}

func protectedAttachmentError(ctx context.Context, err error) gen.ImplResponse {
	const operation = "GetFileByPathSubmodelRepo"
	status := http.StatusInternalServerError
	response := common.NewInternalServerError("SMREPO-GETFILEBYPATH-READ attachment content unavailable")
	var postgresError *pgconn.PgError
	switch {
	case errors.As(err, &postgresError) && postgresError.Code == "42501" && postgresError.Message == "ENFORCEMENT-ATTACHMENT-RELATIONSHIP scoped relationship required":
		status, response = http.StatusForbidden, common.NewErrDenied("access denied")
	case common.IsPostgresErrorCode(err, "0A000"), common.IsErrServiceUnavailable(err), errors.Is(err, auth.ErrReBACUnavailable):
		status, response = http.StatusServiceUnavailable, common.NewErrServiceUnavailable("SMREPO-GETFILEBYPATH-PROFILE protected attachment unavailable")
	default:
		slog.ErrorContext(ctx, "Protected attachment read failed", "error.code", "SMREPO-GETFILEBYPATH-READ", "error", err)
	}
	return newAPIErrorResponse(response, status, operation, "DownloadFileAttachment")
}
