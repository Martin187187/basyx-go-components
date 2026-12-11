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
	"io"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/jackc/pgx/v5/pgconn"
)

const putFileAttachmentFunction = "basyx_enforcement.put_file_attachment"

// HasFileAttachmentPutGrant checks the scoped UPDATE relationship of the addressed File.
func (w *Writer) HasFileAttachmentPutGrant(ctx context.Context) (bool, error) {
	req, ok := fileAttachmentWriteRequest(ctx, http.MethodPut)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.file_attachment_put_admission")
}

// PutFileAttachment associates the streamed bytes with the File in the signed write transaction.
func (w *Writer) PutFileAttachment(ctx context.Context, identifier, element string, input io.Reader, declaration binarycontent.UploadDeclaration) error {
	req, ok := fileAttachmentWriteRequest(ctx, http.MethodPut)
	if !ok || req.Identifier != identifier || req.ElementPath != element {
		return common.NewErrDenied("SMREPO-UPLOADFILEHIST-TARGET verified attachment required")
	}
	if input == nil {
		return common.NewErrBadRequest("SMREPO-UPLOADATTACHMENT-MISSINGFILE file payload is required")
	}
	req.FileUploadMaximum = common.UploadMaxSizeBytesFromContext(ctx)
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return fileAttachmentPutError(err)
	}
	defer func() { _ = tx.Rollback() }()
	stored, fallback, err := openFileAttachmentUpload(ctx, tx)
	if err != nil {
		return fileAttachmentPutError(err)
	}
	stage := stagedBinaryUpload{ctx: ctx, tx: tx, maximum: req.FileUploadMaximum}
	metadata, err := stageManagedAttachmentBytes(&stage, input, declaration, stored, fallback, "SMREPO-UPLOADATTACHMENT-RESOLVEMIME")
	if err != nil {
		return fileAttachmentPutError(err)
	}
	digest := sha256.Sum256(metadata)
	req.MutationHash = hex.EncodeToString(digest[:])
	if err = w.authorizeEnvelope(ctx, &req); err != nil {
		return fileAttachmentPutError(err)
	}
	if err = bind(ctx, tx, w.key, req); err != nil {
		return fileAttachmentPutError(err)
	}
	return commitFileAttachment(ctx, tx, identifier, string(metadata))
}

func openFileAttachmentUpload(ctx context.Context, tx *sql.Tx) (binarycontent.StoredMetadata, string, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.begin_file_attachment_put")).
		Select("filename", "content_type", "fallback").Prepared(true).ToSQL()
	if err != nil {
		return binarycontent.StoredMetadata{}, "", err
	}
	var filename, mimeType sql.NullString
	var fallback string
	err = tx.QueryRowContext(ctx, query, args...).Scan(&filename, &mimeType, &fallback)
	return binarycontent.StoredMetadata{FileName: filename.String, ContentType: mimeType.String}, fallback, err
}

func commitFileAttachment(ctx context.Context, tx *sql.Tx, identifier, metadata string) error {
	target := conditional.Ref(conditional.KindSubmodel, identifier)
	if conditional.EvaluatesPreconditions(ctx) {
		existed, previous, _, err := runManagedAttachmentPut(ctx, tx, putFileAttachmentFunction, metadata, false)
		if err != nil {
			return fileAttachmentPutError(err)
		}
		conditional.SetAddressedExistence(ctx, target, existed)
		if err = conditional.CheckProtectedPut(ctx, target, true, previous); err != nil {
			return err
		}
	}
	_, previous, current, err := runManagedAttachmentPut(ctx, tx, putFileAttachmentFunction, metadata, true)
	if err != nil {
		return fileAttachmentPutError(err)
	}
	return conditional.CommitProtectedUpdate(ctx, tx, target, previous, current)
}

func fileAttachmentPutError(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return err
	}
	switch pg.Code {
	case "BX001", "BX002":
		return err
	case "P0002":
		return common.NewErrNotFound("SMREPO-FILEATTEXISTS-NOTFOUND Submodel element not found")
	case "42809":
		return common.NewErrMethodNotAllowed("SMREPO-FILEATTEXISTS-NOTFILE Submodel element is not of type File")
	case "42501":
		return common.NewErrDenied("SMREPO-PUTFILEBYPATH-ABACDENIED writing this file attachment is not allowed")
	case "0A000":
		return common.NewErrServiceUnavailable("SMREPO-UPLOADFILEHIST-PROFILE attachment storage or recording requires qualification")
	default:
		return fmt.Errorf("SMREPO-UPLOADFILEHIST-EXEC: %w", err)
	}
}
