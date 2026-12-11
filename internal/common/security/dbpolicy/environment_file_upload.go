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
	"encoding/json"
	"io"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
)

// EnvironmentFilePart binds one supplementary part to a File in the uploaded document.
type EnvironmentFilePart struct {
	Identifier  string                          `json:"id"`
	Kind        string                          `json:"kind"`
	ElementPath string                          `json:"path"`
	Digest      string                          `json:"digest"`
	Size        int64                           `json:"size"`
	Declaration binarycontent.UploadDeclaration `json:"-"`
	Open        func() (io.ReadCloser, error)   `json:"-"`
}

// ImportEnvironmentFiles stores the canonical graph and its supplementary bytes atomically.
func (w *Writer) ImportEnvironmentFiles(ctx context.Context, file io.ReadSeeker, raw []byte, parts []EnvironmentFilePart, limits common.AASXLimits) error {
	stage, err := w.openEnvironmentFileWriter(ctx, file)
	if err != nil {
		return err
	}
	defer func() { _ = stage.Close() }()
	manifest, err := json.Marshal(struct {
		Document         json.RawMessage       `json:"document"`
		Files            []EnvironmentFilePart `json:"files"`
		Maximum          uint64                `json:"maximum"`
		ThumbnailMaximum uint64                `json:"thumbnailMaximum"`
	}{raw, parts, limits.MaxPartExpandedSizeBytes, limits.MaxThumbnailSizeBytes})
	if err != nil {
		return environmentUploadError(err)
	}
	if err = stage.writeEnvironmentFileUpload(ctx, "basyx_enforcement.prepare_environment_file_upload", manifest); err != nil {
		return environmentUploadError(err)
	}
	for i, part := range parts {
		if err = stage.storeEnvironmentFile(ctx, i+1, part); err != nil {
			return environmentUploadError(err)
		}
	}
	if err = stage.runEnvironmentUpload(ctx, "basyx_enforcement.complete_environment_file_upload"); err != nil {
		return environmentUploadError(err)
	}
	return stage.commitEnvironmentUpload()
}

func (w *Writer) openEnvironmentFileWriter(ctx context.Context, file io.ReadSeeker) (*aasxPackageUpload, error) {
	upload, async := file.(*scopedAsyncUpload)
	if !async {
		return w.environmentFileStage(file)
	}
	if upload == nil || upload.store.writer != w || upload.store.path != EnvironmentAsyncUploadPath || upload.reader == nil {
		return nil, common.NewErrDenied("DBPOLICY-ENVUPLOAD-WORKER verified Environment upload worker required")
	}
	offset := upload.reader.offset
	if err := upload.Close(); err != nil {
		return nil, environmentUploadError(err)
	}
	request := upload.request()
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, environmentUploadError(err)
	}
	upload.reader = &aasxPackageUpload{
		stagedBinaryUpload: stagedBinaryUpload{ctx: ctx, tx: tx, size: upload.size},
		writer:             w, request: request, offset: offset,
		inspection: "basyx_enforcement.inspect_aasx_async_upload",
	}
	return upload.reader, nil
}

func (w *Writer) environmentFileStage(file io.ReadSeeker) (*aasxPackageUpload, error) {
	stage, ok := file.(*aasxPackageUpload)
	if !ok || stage == nil || stage.writer != w || stage.tx == nil || stage.request.Path != EnvironmentUploadPath {
		return nil, common.NewInternalServerError("DBPOLICY-ENVUPLOAD-STAGE verified transaction-owned upload required")
	}
	return stage, nil
}

func (s *aasxPackageUpload) runEnvironmentUpload(ctx context.Context, function string, params ...any) error {
	query, args, err := binaryUploadQuery(function, params...)
	if err != nil {
		return err
	}
	_, err = s.tx.ExecContext(ctx, query, args...)
	return err
}

func (s *aasxPackageUpload) writeEnvironmentUpload(ctx context.Context, function string, raw []byte) error {
	if err := s.bindEnvironmentUpload(ctx, raw); err != nil {
		return err
	}
	return s.runEnvironmentUpload(ctx, function, string(raw))
}

func (s *aasxPackageUpload) writeEnvironmentFileUpload(ctx context.Context, function string, raw []byte) error {
	if err := s.writeEnvironmentUpload(ctx, function, raw); err != nil {
		return err
	}
	return s.bindEnvironmentUpload(ctx, nil)
}

func (s *aasxPackageUpload) bindEnvironmentUpload(ctx context.Context, raw []byte) error {
	request := s.request
	if raw != nil {
		hash := sha256.Sum256(raw)
		request.MutationHash = hex.EncodeToString(hash[:])
	}
	if err := s.writer.authorizeEnvelope(ctx, &request); err != nil {
		return err
	}
	return bind(ctx, s.tx, s.writer.key, request)
}

func (s *aasxPackageUpload) commitEnvironmentUpload() error {
	if err := s.tx.Commit(); err != nil {
		return environmentUploadError(err)
	}
	s.tx, s.cached = nil, nil
	return nil
}

func (s *aasxPackageUpload) storeEnvironmentFile(ctx context.Context, index int, part EnvironmentFilePart) error {
	if err := s.runEnvironmentUpload(ctx, "basyx_enforcement.begin_environment_file_part", index); err != nil {
		return err
	}
	source, err := part.Open()
	if err != nil {
		return err
	}
	stage := &stagedBinaryUpload{ctx: ctx, tx: s.tx, maximum: part.Size, appendFunction: "basyx_enforcement.append_environment_file_part"}
	metadata, err := stageManagedAttachmentBytes(stage, source, part.Declaration, binarycontent.StoredMetadata{}, "", "AASENV-ENVUPLOAD-FILEMIME")
	closeErr := source.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return s.writeEnvironmentFileUpload(ctx, "basyx_enforcement.finish_environment_file_part", metadata)
}
