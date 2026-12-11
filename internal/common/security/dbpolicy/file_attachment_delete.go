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
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const fileAttachmentSuffix = "/attachment"

func fileAttachmentWriteRequest(ctx context.Context, method string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != method || !strings.HasSuffix(op.Path, fileAttachmentSuffix) {
		return requestEnvelope{}, false
	}
	if strings.HasPrefix(op.Path, "/shells/") {
		req, representation, ok := linkedSubmodelPath(op.Method, op.Path)
		return req, ok && common.IsConcreteIDShortPath(req.ElementPath) &&
			string(representation) == "submodel-elements/"+req.ElementPath+fileAttachmentSuffix
	}
	target, ok := strings.CutPrefix(op.Path, "/submodels/")
	rawIdentifier, address, addressed := strings.Cut(target, "/submodel-elements/")
	element := strings.TrimSuffix(address, fileAttachmentSuffix)
	identifier, err := common.DecodeAPIIdentifier(rawIdentifier)
	if !ok || !addressed || err != nil || !common.IsConcreteIDShortPath(element) ||
		!common.MatchesResourcePath(op.Path, "/submodels/", identifier, "/submodel-elements/"+element+fileAttachmentSuffix) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier, ElementPath: element}, true
}

// HasFileAttachmentDeleteGrant checks the scoped UPDATE relationship of the addressed File.
func (w *Writer) HasFileAttachmentDeleteGrant(ctx context.Context) (bool, error) {
	req, ok := fileAttachmentWriteRequest(ctx, http.MethodDelete)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.file_attachment_delete_admission")
}

// DeleteFileAttachment clears one File attachment under a signed direct or Shell-linked request.
func (w *Writer) DeleteFileAttachment(ctx context.Context, identifier, element string) error {
	req, ok := fileAttachmentWriteRequest(ctx, http.MethodDelete)
	if !ok || req.Identifier != identifier || req.ElementPath != element {
		return common.NewErrDenied("SMREPO-DELETEFILEHIST-TARGET verified attachment required")
	}
	hash := sha256.Sum256(nil)
	req.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return conditional.CommitProtectedDelete(ctx, tx, conditional.Ref(conditional.KindSubmodel, identifier), func(remove bool) (int64, error) {
		return deleteFileAttachment(ctx, tx, remove)
	})
}

func deleteFileAttachment(ctx context.Context, tx *sql.Tx, remove bool) (int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_file_attachment", remove)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("SMREPO-DELETEFILEHIST-QUERY: %w", err)
	}
	var previous int64
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&previous); err != nil {
		return 0, fileAttachmentDeleteError(err)
	}
	return previous, nil
}

func fileAttachmentDeleteError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "BX001", "BX002":
			return err
		case "P0002":
			if pg.Message == "ENFORCEMENT-DELETEFILE-NOTFILE" {
				return common.NewErrNotFound("submodel element not found")
			}
			return common.NewErrNotFound("SMREPO-DELETEFILEHIST-NOTFOUND Submodel element not found")
		case "42501":
			return common.NewErrDenied("SMREPO-DELETEFILEHIST-ABACDENIED Mutating this file attachment is not allowed")
		case "0A000":
			return common.NewErrServiceUnavailable("SMREPO-DELETEFILEHIST-PROFILE attachment storage or recording requires qualification")
		}
	}
	return fmt.Errorf("SMREPO-DELETEFILEHIST-EXEC: %w", err)
}
