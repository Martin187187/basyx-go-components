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

// Package dbpolicy binds verified request identity to protected database operations.
package dbpolicy

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// SerializationPath is the ordinary aggregate READ route.
const SerializationPath = "/serialization"
const serializationAllowed = "basyx_enforcement.serialization_allowed"

// SerializationAdmission checks the scoped aggregate policy before dispatch.
func (r *Reader) SerializationAdmission(primary *sql.DB) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		return r.staticRouteAllowed(ctx, primary, requestEnvelope{Method: http.MethodGet, Path: SerializationPath}, serializationAllowed)
	}
}

// GuardSerializationStub retains the authorized 501 on a standalone repository.
func (r *Reader) GuardSerializationStub(primary *sql.DB, next http.Handler) http.HandlerFunc {
	return r.guardStaticRoute(primary, next, requestEnvelope{Method: http.MethodGet, Path: SerializationPath}, serializationAllowed, "Serialization")
}

// SerializationSnapshot holds every member and thumbnail in one authorized snapshot.
type SerializationSnapshot struct {
	reader   *Reader
	snapshot *readSnapshot
}

// OpenSerialization admits the exact aggregate READ under the snapshot used for its members.
func (r *Reader) OpenSerialization(ctx context.Context, primary *sql.DB) (*SerializationSnapshot, error) {
	snapshot, err := r.openReadRequest(ctx, primary, requestEnvelope{Method: http.MethodGet, Path: SerializationPath})
	if err != nil {
		return nil, err
	}
	serialization := &SerializationSnapshot{reader: r, snapshot: snapshot}
	if err = serialization.checkAdmission(ctx); err != nil {
		serialization.Close()
		return nil, err
	}
	return serialization, nil
}

func (s *SerializationSnapshot) checkAdmission(ctx context.Context) error {
	if err := bind(ctx, s.snapshot.tx, s.reader.key, s.snapshot.request); err != nil {
		return err
	}
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func(serializationAllowed)).ToSQL()
	if err != nil {
		return err
	}
	var allowed bool
	if err = s.snapshot.tx.QueryRowContext(ctx, query, args...).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return common.NewErrDenied("AASENV-SERIALIZATION-DENIED access denied")
	}
	return nil
}

// Close releases the serialization snapshot after its projected output is fully staged or streamed.
func (s *SerializationSnapshot) Close() { s.snapshot.close() }

func (s *SerializationSnapshot) bindMember(ctx context.Context, kind, id string) error {
	req := s.snapshot.request
	req.SerializationMember, req.Identifier = kind, id
	req.WithBlobValue = kind == "submodel"
	return bind(ctx, s.snapshot.tx, s.reader.key, req)
}

// ReadShell reads the requested Shell using its masks on the original serialization route.
func (s *SerializationSnapshot) ReadShell(ctx context.Context, id string) (map[string]any, error) {
	if err := s.bindMember(ctx, "shell", id); err != nil {
		return nil, err
	}
	shell, _, err := readBoundShellDocument(ctx, s.snapshot.tx)
	return shell, err
}

// ReadSubmodel decodes the complete scoped Submodel using the standard protected reader.
func (s *SerializationSnapshot) ReadSubmodel(ctx context.Context, id string, includeFiles bool, read func(*sql.Tx) error) error {
	req := s.snapshot.request
	req.SerializationMember, req.Identifier, req.WithBlobValue, req.SerializationFiles = "submodel", id, true, includeFiles
	if err := bind(ctx, s.snapshot.tx, s.reader.key, req); err != nil {
		return err
	}
	return read(s.snapshot.tx)
}

// ReadConcept yields only the serialized companion's independently authorized projection.
func (s *SerializationSnapshot) ReadConcept(ctx context.Context, id string) ([]byte, []byte, error) {
	if err := s.bindMember(ctx, "concept", id); err != nil {
		return nil, nil, err
	}
	document, references, _, err := readConceptDescriptionProjection(ctx, s.snapshot.tx)
	return document, references, err
}

// StreamThumbnail supplies only signed bounded chunks of one serialized Shell's thumbnail.
func (s *SerializationSnapshot) StreamThumbnail(ctx context.Context, id string, use func(string, string, string, io.Reader) error) error {
	if err := s.bindMember(ctx, "thumbnail", id); err != nil {
		return err
	}
	query, _, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_thumbnail_chunk", int64(0))).
		Select("disposition", "file_name", "file_type", "file_path", "resource_revision", "chunk").Prepared(true).ToSQL()
	if err != nil {
		return err
	}
	var disposition, name, contentType, path string
	var revision int64
	stream := &signedDownloadStream{snapshot: s.snapshot, readChunk: func(offset int64) ([]byte, error) {
		var chunk []byte
		err := s.snapshot.tx.QueryRowContext(ctx, query, offset).Scan(&disposition, &name, &contentType, &path, &revision, &chunk)
		return chunk, err
	}}
	if err = stream.load(); err != nil {
		return fmt.Errorf("DBPOLICY-SERIALIZATION-THUMBNAIL: %w", err)
	}
	if disposition != "download" {
		return sql.ErrNoRows
	}
	return use(name, contentType, path, stream)
}

// StreamAttachment reads bounded chunks of the exact File whose projection supplied the proof.
func (s *SerializationSnapshot) StreamAttachment(ctx context.Context, id, proof string, use func(string, string, int64, io.Reader) error) error {
	req := s.snapshot.request
	req.SerializationMember, req.Identifier, req.SerializationAttachment = "attachment", id, proof
	if err := bind(ctx, s.snapshot.tx, s.reader.key, req); err != nil {
		return err
	}
	query, _, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_attachment", int64(0))).
		Select("disposition", "file_name", "content_type", "stored_size", "chunk").Prepared(true).ToSQL()
	if err != nil {
		return err
	}
	var disposition string
	var name, contentType sql.NullString
	var size sql.NullInt64
	stream := &signedDownloadStream{snapshot: s.snapshot, readChunk: func(offset int64) ([]byte, error) {
		var chunk []byte
		err := s.snapshot.tx.QueryRowContext(ctx, query, offset).Scan(&disposition, &name, &contentType, &size, &chunk)
		return chunk, err
	}}
	if err = stream.load(); err != nil {
		return fmt.Errorf("DBPOLICY-SERIALIZATION-ATTACHMENT: %w", err)
	}
	if disposition != "download" {
		return sql.ErrNoRows
	}
	return use(name.String, contentType.String, size.Int64, stream)
}
