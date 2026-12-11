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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
)

type stagedBinaryUpload struct {
	ctx            context.Context
	tx             *sql.Tx
	maximum, size  int64
	appendFunction string
}

func binaryUploadQuery(function string, arguments ...any) (string, []any, error) {
	return goqu.Dialect(common.Dialect).Select(goqu.Func(function, arguments...)).Prepared(true).ToSQL()
}

func (s *stagedBinaryUpload) copyInput(input io.Reader) error {
	function := s.appendFunction
	if function == "" {
		function = "basyx_enforcement.append_binary_upload"
	}
	query, _, err := binaryUploadQuery(function, []byte{})
	if err != nil {
		return err
	}
	buffer := make([]byte, binaryChunkSize)
	filled := 0
	for {
		n, readErr := input.Read(buffer[filled:])
		filled += n
		if int64(filled) > s.maximum-s.size {
			return s.limitError()
		}
		if filled == len(buffer) || errors.Is(readErr, io.EOF) {
			if err = s.append(query, buffer[:filled]); err != nil {
				return err
			}
			filled = 0
		}
		if readErr != nil {
			return s.endOfInput(readErr)
		}
		if err = s.ctx.Err(); err != nil {
			return err
		}
	}
}

func (s *stagedBinaryUpload) append(query string, chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	if _, err := s.tx.ExecContext(s.ctx, query, chunk); err != nil {
		if common.IsPostgresErrorCode(err, "22001") {
			return s.limitError()
		}
		return err
	}
	s.size += int64(len(chunk))
	return nil
}

func (s *stagedBinaryUpload) endOfInput(err error) error {
	var limit *http.MaxBytesError
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case errors.As(err, &limit):
		return s.limitError()
	case common.IsErrPayloadTooLarge(err):
		return err
	default:
		return common.NewInternalServerError("BINARYCONTENT-STORE-READ " + err.Error())
	}
}

func (s *stagedBinaryUpload) limitError() error {
	return common.NewErrPayloadTooLarge(fmt.Sprintf("BINARYCONTENT-STORE-TOOLARGE upload exceeds configured maximum of %d bytes", s.maximum))
}

func (s *stagedBinaryUpload) Size() int64 { return s.size }

type managedAttachmentUploadMetadata struct {
	FileName    string `json:"fileName"`
	ContentType string `json:"contentType"`
	Digest      string `json:"digest"`
	PathToken   string `json:"pathToken"`
	Size        int64  `json:"size"`
}

func stageManagedAttachmentBytes(stage *stagedBinaryUpload, input io.Reader, declaration binarycontent.UploadDeclaration, stored binarycontent.StoredMetadata, fallback, mismatchCode string) ([]byte, error) {
	upload, err := binarycontent.ResolveUpload(input, declaration, stored, fallback)
	if err != nil {
		return nil, err
	}
	if upload.TypeMismatch {
		slog.WarnContext(stage.ctx, "detected attachment content type differs from declared content type; preserving declared content type", "error.code", mismatchCode)
	}
	reference, err := binarycontent.NewReference(0, binarycontent.Content{}, upload.FileName)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	if err = stage.copyInput(io.TeeReader(upload.Content, digest)); err != nil {
		return nil, err
	}
	return json.Marshal(managedAttachmentUploadMetadata{
		FileName: reference.SafeFileName, ContentType: upload.ContentType, Digest: hex.EncodeToString(digest.Sum(nil)),
		PathToken: reference.PathToken, Size: stage.size,
	})
}

func runManagedAttachmentPut(ctx context.Context, tx *sql.Tx, function, metadata string, apply bool) (bool, int64, int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func(function, metadata, apply)).
		Select("existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return false, 0, 0, err
	}
	var existed bool
	var previous, current int64
	err = tx.QueryRowContext(ctx, query, args...).Scan(&existed, &previous, &current)
	return existed, previous, current, err
}
