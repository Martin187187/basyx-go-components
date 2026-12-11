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
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const shellThumbnailSuffix = "/asset-information/thumbnail"

// OpenShellThumbnail returns a signed download or the visible external location.
func (r *Reader) OpenShellThumbnail(ctx context.Context, primary *sql.DB, identifier string) (model.StreamDownload, string, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, "/shells/", identifier, shellThumbnailSuffix) {
		return model.StreamDownload{}, "", common.NewErrBadRequest("DBPOLICY-SHELLTHUMBNAIL-BIND verified Shell thumbnail required")
	}
	q, _, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_thumbnail_chunk", int64(0))).
		Select("disposition", "file_name", "file_type", "file_path", "resource_revision", "chunk").Prepared(true).ToSQL()
	if err != nil {
		return model.StreamDownload{}, "", fmt.Errorf("DBPOLICY-SHELLTHUMBNAIL-QUERY: %w", err)
	}
	snapshot, err := r.openReadRequest(ctx, primary, requestEnvelope{Method: http.MethodGet, Path: op.Path, Identifier: identifier})
	if err != nil {
		return model.StreamDownload{}, "", err
	}
	if err = bind(ctx, snapshot.tx, r.key, snapshot.request); err != nil {
		snapshot.close()
		return model.StreamDownload{}, "", err
	}
	return openShellThumbnailStream(ctx, snapshot, q, identifier)
}

func openShellThumbnailStream(ctx context.Context, snapshot *readSnapshot, query, identifier string) (model.StreamDownload, string, error) {
	var disposition, filename, contentType, location string
	var revision int64
	stream := &signedDownloadStream{snapshot: snapshot, readChunk: func(offset int64) ([]byte, error) {
		var chunk []byte
		err := snapshot.tx.QueryRowContext(ctx, query, offset).Scan(&disposition, &filename, &contentType, &location, &revision, &chunk)
		if err != nil {
			return nil, fmt.Errorf("DBPOLICY-SHELLTHUMBNAIL-READ: %w", err)
		}
		return chunk, nil
	}}
	if err := stream.load(); err != nil {
		_ = stream.Close()
		return model.StreamDownload{}, "", err
	}
	if disposition != "download" {
		_ = stream.Close()
		return shellThumbnailNonDownload(disposition, location)
	}
	contentType = strings.TrimSpace(contentType)
	if contentType == "" {
		contentType = http.DetectContentType(stream.chunk)
		if len(stream.chunk) == 0 {
			contentType = "application/octet-stream"
		}
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAAS, identifier), revision)
	return model.StreamDownload{Content: stream, ContentType: contentType, Filename: filename}, "", nil
}

func shellThumbnailNonDownload(disposition, location string) (model.StreamDownload, string, error) {
	switch disposition {
	case "redirect":
		return model.StreamDownload{}, location, nil
	case "thumbnail_missing":
		return model.StreamDownload{}, "", common.NewErrNotFound("AASREPO-THUMBNAIL-NOTFOUND Thumbnail not found")
	case "data_missing":
		return model.StreamDownload{}, "", common.NewErrNotFound("AASREPO-GETTHUMBNAIL-DATANOTFOUND Thumbnail data not found")
	default:
		return model.StreamDownload{}, "", fmt.Errorf("DBPOLICY-SHELLTHUMBNAIL-OUTPUT unexpected disposition %q", disposition)
	}
}

func shellThumbnailWriteRequest(ctx context.Context, method string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != method {
		return requestEnvelope{}, false
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(op.Path, ShellCollection+"/"), shellThumbnailSuffix)
	identifier, err := common.DecodeAPIIdentifier(encoded)
	if err != nil || !common.MatchesResourcePath(op.Path, ShellCollection+"/", identifier, shellThumbnailSuffix) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier}, true
}

// HasShellThumbnailDeleteGrant checks the scoped UPDATE relationship on the addressed Shell.
func (w *Writer) HasShellThumbnailDeleteGrant(ctx context.Context) (bool, error) {
	request, ok := shellThumbnailWriteRequest(ctx, http.MethodDelete)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_thumbnail_delete_admission")
}

// DeleteShellThumbnail removes only the addressed Shell's thumbnail and advances its revision.
func (w *Writer) DeleteShellThumbnail(ctx context.Context, identifier string) error {
	request, ok := shellThumbnailWriteRequest(ctx, http.MethodDelete)
	if !ok || request.Identifier != identifier {
		return common.NewErrDenied("AASREPO-DELTHUMBNAIL-TARGET verified Shell thumbnail required")
	}
	hash := sha256.Sum256(nil)
	request.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindAAS, identifier)
	return conditional.CommitProtectedDelete(ctx, tx, target, func(remove bool) (int64, error) {
		q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_shell_thumbnail", remove)).Prepared(true).ToSQL()
		if err != nil {
			return 0, fmt.Errorf("AASREPO-DELTHUMBNAIL-QUERY: %w", err)
		}
		var previous int64
		err = tx.QueryRowContext(ctx, q, args...).Scan(&previous)
		return previous, shellThumbnailDeleteError(identifier, err)
	})
}

func shellThumbnailDeleteError(identifier string, err error) error {
	var pg *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &pg) && pg.Code == "P0002" && pg.Message == "ENFORCEMENT-DELTHUMBNAIL-DATA":
		return common.NewErrNotFound("AASREPO-DELTHUMBNAIL-DATANOTFOUND Thumbnail data not found")
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("AASREPO-DELTHUMBNAIL-AASNOTFOUND Asset Administration Shell with ID '" + identifier + "' not found")
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("AASREPO-DELTHUMBNAIL-ABACDENIED deleting this thumbnail is not allowed")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("AASREPO-DELTHUMBNAIL-PROFILE unqualified thumbnail storage or policy")
	default:
		return fmt.Errorf("AASREPO-DELTHUMBNAIL-EXEC: %w", err)
	}
}

// HasShellThumbnailPutGrant checks the scoped UPDATE relationship on the owning Shell.
func (w *Writer) HasShellThumbnailPutGrant(ctx context.Context) (bool, error) {
	request, ok := shellThumbnailWriteRequest(ctx, http.MethodPut)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_thumbnail_put_admission")
}

// PutShellThumbnail stages the stream and replaces the thumbnail in the authorized Shell transaction.
func (w *Writer) PutShellThumbnail(ctx context.Context, identifier string, input io.Reader, declaration binarycontent.UploadDeclaration) error {
	request, ok := shellThumbnailWriteRequest(ctx, http.MethodPut)
	if !ok || request.Identifier != identifier {
		return common.NewErrDenied("AASREPO-PUTTHUMBNAIL-TARGET verified Shell thumbnail required")
	}
	if input == nil {
		return common.NewErrBadRequest("AASREPO-PUTTHUMBNAIL-MISSINGFILE file payload is required")
	}
	request.ThumbnailUploadMaximum = common.UploadMaxSizeBytesFromContext(ctx)
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	defer func() { _ = tx.Rollback() }()
	stored, err := openThumbnailUpload(ctx, tx)
	if err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	staged := stagedBinaryUpload{ctx: ctx, tx: tx, maximum: request.ThumbnailUploadMaximum}
	metadata, err := stageManagedAttachmentBytes(&staged, input, declaration, stored, "thumbnail", "AASREPO-PUTTHUMBNAIL-RESOLVEMIME")
	if err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	digest := sha256.Sum256(metadata)
	request.MutationHash = hex.EncodeToString(digest[:])
	if err = w.authorizeEnvelope(ctx, &request); err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	if err = bind(ctx, tx, w.key, request); err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	return commitShellThumbnail(ctx, tx, identifier, string(metadata))
}

func openThumbnailUpload(ctx context.Context, tx *sql.Tx) (binarycontent.StoredMetadata, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.begin_shell_thumbnail_put")).
		Select("filename", "content_type").Prepared(true).ToSQL()
	if err != nil {
		return binarycontent.StoredMetadata{}, err
	}
	var filename, mimeType sql.NullString
	err = tx.QueryRowContext(ctx, query, args...).Scan(&filename, &mimeType)
	return binarycontent.StoredMetadata{FileName: filename.String, ContentType: mimeType.String}, err
}

func commitShellThumbnail(ctx context.Context, tx *sql.Tx, identifier, metadata string) error {
	target := conditional.Ref(conditional.KindAAS, identifier)
	if conditional.EvaluatesPreconditions(ctx) {
		existed, previous, _, err := runManagedAttachmentPut(ctx, tx, "basyx_enforcement.put_shell_thumbnail", metadata, false)
		if err != nil {
			return shellThumbnailPutError(identifier, err)
		}
		conditional.SetAddressedExistence(ctx, target, existed)
		if err = conditional.CheckProtectedPut(ctx, target, true, previous); err != nil {
			return err
		}
	}
	_, previous, current, err := runManagedAttachmentPut(ctx, tx, "basyx_enforcement.put_shell_thumbnail", metadata, true)
	if err != nil {
		return shellThumbnailPutError(identifier, err)
	}
	return conditional.CommitProtectedUpdate(ctx, tx, target, previous, current)
}

func shellThumbnailPutError(identifier string, err error) error {
	switch {
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("AASREPO-PUTTHUMBNAIL-AASNOTFOUND Asset Administration Shell with ID '" + identifier + "' not found")
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("AASREPO-PUTTHUMBNAIL-ABACDENIED updating this AAS is not allowed")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("AASREPO-PUTTHUMBNAIL-PROFILE unqualified thumbnail storage or policy")
	default:
		return err
	}
}
