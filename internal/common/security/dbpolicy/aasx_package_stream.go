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
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

const binaryChunkSize = 256 << 10
const aasxPackagePrefix = AASXPackageCollection + "/"

// HasAASXPackageDeleteGrant checks the relationship grant for one addressed package.
func (w *Writer) HasAASXPackageDeleteGrant(ctx context.Context) (bool, error) {
	request, allowed := aasxPackageOperation(ctx, http.MethodDelete)
	if !allowed {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.resource_delete_admission")
}

func aasxPackageOperation(ctx context.Context, method string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != method {
		return requestEnvelope{}, false
	}
	token, found := strings.CutPrefix(op.Path, aasxPackagePrefix)
	if !found {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeString(token)
	if err != nil || !common.MatchesResourcePath(op.Path, aasxPackagePrefix, id, "") {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: method, Path: op.Path, Identifier: id}, true
}

// AASXPackageAdmission preserves ordinary relationship-only admission on the addressed route.
func (r *Reader) AASXPackageAdmission(primary *sql.DB) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		request, ok := aasxPackageOperation(ctx, http.MethodGet)
		if !ok {
			return false, nil
		}
		var allowed bool
		err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
			q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.aasx_package_admission")).ToSQL()
			if err == nil {
				err = tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
			}
			return aasxPackageReadError(err)
		})
		return allowed, err
	}
}

// OpenAASXPackage binds one download and returns a stream that owns its read snapshot.
func (r *Reader) OpenAASXPackage(ctx context.Context, primary *sql.DB, identifier string) (string, io.ReadCloser, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, aasxPackagePrefix, identifier, "") {
		return "", nil, common.NewErrBadRequest("DBPOLICY-AASXFILE-TARGET invalid package identifier")
	}
	query, _, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_aasx_package_chunk", int64(0))).
		Select("file_name", "resource_revision", "chunk").Prepared(true).ToSQL()
	if err != nil {
		return "", nil, fmt.Errorf("DBPOLICY-AASXFILE-QUERY: %w", err)
	}
	request := requestEnvelope{Method: http.MethodGet, Path: op.Path, Identifier: identifier}
	snapshot, err := r.openReadRequest(ctx, primary, request)
	if err != nil {
		return "", nil, err
	}
	if err = bind(ctx, snapshot.tx, r.key, snapshot.request); err != nil {
		snapshot.close()
		return "", nil, err
	}
	var name string
	var revision int64
	stream := &signedDownloadStream{snapshot: snapshot, readChunk: func(offset int64) ([]byte, error) {
		var data []byte
		err := snapshot.tx.QueryRowContext(ctx, query, offset).Scan(&name, &revision, &data)
		return data, aasxPackageReadError(err)
	}}
	if err = stream.load(); err != nil {
		_ = stream.Close()
		return "", nil, err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAASXPackage, identifier), revision)
	return name, stream, nil
}

func aasxPackageReadError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return common.NewErrNotFound("AASXFS-GETPACKAGE-NOTFOUND package not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("DBPOLICY-AASXFILE-PROFILE unqualified package download policy or storage")
	default:
		return fmt.Errorf("DBPOLICY-AASXFILE-EXEC: %w", err)
	}
}

// signedDownloadStream holds at most one chunk from the authorized transaction.
type signedDownloadStream struct {
	snapshot  *readSnapshot
	readChunk func(int64) ([]byte, error)
	chunk     []byte
	offset    int64
	last      bool
}

func (s *signedDownloadStream) load() error {
	chunk, err := s.readChunk(s.offset)
	if err != nil {
		return err
	}
	s.chunk = chunk
	s.offset += binaryChunkSize
	s.last = len(s.chunk) < binaryChunkSize
	return nil
}

func (s *signedDownloadStream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if s.snapshot == nil {
		return 0, io.ErrClosedPipe
	}
	if len(s.chunk) == 0 && !s.last {
		if err := s.load(); err != nil {
			_ = s.Close()
			return 0, err
		}
	}
	if len(s.chunk) == 0 {
		return 0, io.EOF
	}
	n := copy(b, s.chunk)
	s.chunk = s.chunk[n:]
	return n, nil
}

func (s *signedDownloadStream) Close() error {
	if s.snapshot != nil {
		s.snapshot.close()
		s.snapshot = nil
		s.readChunk = nil
		s.chunk = nil
	}
	return nil
}
