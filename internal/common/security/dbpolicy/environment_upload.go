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
	"encoding/hex"
	"fmt"
	"io"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// EnvironmentUploadPath is the ordinary aggregate Environment import.
const EnvironmentUploadPath = "/upload"

// EnvironmentAsyncUploadPath is the Environment's asynchronous import collection.
const EnvironmentAsyncUploadPath = "/upload-async"

func isEnvironmentUploadPath(path string) bool {
	return path == EnvironmentUploadPath || path == EnvironmentAsyncUploadPath
}

// StageEnvironmentUpload reserves a private transaction-owned stream for one verified import.
func (w *Writer) StageEnvironmentUpload(ctx context.Context, input io.Reader, maximum int64) (common.StagedUpload, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost || !isEnvironmentUploadPath(op.Path) {
		return nil, common.NewErrDenied("DBPOLICY-ENVUPLOAD-ROUTE verified upload target required")
	}
	return w.stageResourceUpload(ctx, requestEnvelope{Method: op.Method, Path: op.Path}, input, maximum)
}

// HasEnvironmentUploadGrant checks scoped relationship admission for the mounted aggregate handler.
func (w *Writer) HasEnvironmentUploadGrant(ctx context.Context) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost || !isEnvironmentUploadPath(op.Path) {
		return false, nil
	}
	return w.hasMutationGrant(ctx, requestEnvelope{Method: op.Method, Path: op.Path}, "basyx_enforcement.environment_upload_grant")
}

// ImportEnvironment commits all validated resource bodies and removes the private byte stage.
func (w *Writer) ImportEnvironment(ctx context.Context, file io.ReadSeeker, raw []byte) error {
	if upload, ok := file.(*scopedAsyncUpload); ok {
		return w.importEnvironmentJob(ctx, upload, raw)
	}
	stage, err := w.environmentFileStage(file)
	if err != nil {
		return err
	}
	if err = stage.writeEnvironmentUpload(ctx, "basyx_enforcement.import_environment_upload", raw); err != nil {
		return environmentUploadError(err)
	}
	return stage.commitEnvironmentUpload()
}

func (w *Writer) importEnvironmentJob(ctx context.Context, upload *scopedAsyncUpload, raw []byte) error {
	if upload == nil || upload.store.writer != w || upload.store.path != EnvironmentAsyncUploadPath {
		return common.NewErrDenied("DBPOLICY-ENVUPLOAD-WORKER verified Environment upload worker required")
	}
	if err := upload.Close(); err != nil {
		return environmentUploadError(err)
	}
	request := upload.request()
	hash := sha256.Sum256(raw)
	request.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return environmentUploadError(err)
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := binaryUploadQuery("basyx_enforcement.import_environment_async_upload", string(raw))
	if err != nil {
		return environmentUploadError(err)
	}
	if _, err = tx.ExecContext(ctx, query, args...); err != nil {
		return environmentUploadError(err)
	}
	if err = tx.Commit(); err != nil {
		return environmentUploadError(err)
	}
	return nil
}

func environmentUploadError(err error) error {
	switch {
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("DBPOLICY-ENVUPLOAD-DENIED Environment upload denied")
	case common.IsPostgresErrorCode(err, "22023"), common.IsPostgresUniqueViolation(err):
		return common.NewErrBadRequest("DBPOLICY-ENVUPLOAD-DOCUMENT invalid Environment upload")
	case common.IsPostgresErrorCode(err, "0A000"), common.IsPostgresErrorCode(err, "40001"), common.IsPostgresErrorCode(err, "40P01"):
		return common.NewErrServiceUnavailable("DBPOLICY-ENVUPLOAD-PROFILE Environment upload could not be applied")
	default:
		return fmt.Errorf("DBPOLICY-ENVUPLOAD-EXEC: %w", err)
	}
}
