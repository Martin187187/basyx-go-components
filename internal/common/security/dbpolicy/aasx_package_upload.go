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
	"math"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

type aasxPackageUpload struct {
	stagedBinaryUpload
	writer               *Writer
	request              requestEnvelope
	offset, cachedOffset int64
	cached               []byte
	inspection           string
}

// StageAASXPackage streams one ordinary package upload into a non-exported transaction-owned large object.
func (w *Writer) StageAASXPackage(ctx context.Context, input io.Reader, maximum int64) (common.StagedUpload, error) {
	request, err := aasxUploadOperation(ctx)
	if err != nil {
		return nil, err
	}
	return w.stageResourceUpload(ctx, request, input, maximum)
}

func (w *Writer) stageResourceUpload(ctx context.Context, request requestEnvelope, input io.Reader, maximum int64) (common.StagedUpload, error) {
	if input == nil || maximum <= 0 {
		return nil, common.NewInternalServerError("DBPOLICY-UPLOAD-OPTIONS upload source and configured limit required")
	}
	request.PackageUploadMaximum = maximum
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return nil, aasxUploadError(err)
	}
	stage := &aasxPackageUpload{
		stagedBinaryUpload: stagedBinaryUpload{ctx: ctx, tx: tx, maximum: maximum},
		writer:             w, request: request,
	}
	q, args, err := binaryUploadQuery("basyx_enforcement.begin_aasx_upload")
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err == nil {
		err = stage.copyInput(input)
	}
	if err != nil {
		_ = stage.Close()
		return nil, aasxUploadError(err)
	}
	return stage, nil
}

func aasxUploadOperation(ctx context.Context) (requestEnvelope, error) {
	op, ok := auth.OperationFromContext(ctx)
	if ok && op.Method == http.MethodPost && (op.Path == AASXPackageCollection || op.Path == aasxAsyncCollection) {
		return requestEnvelope{Method: op.Method, Path: op.Path}, nil
	}
	if req, ok := aasxPackageOperation(ctx, http.MethodPut); ok && strings.TrimSpace(req.Identifier) == req.Identifier {
		return req, nil
	}
	return requestEnvelope{}, common.NewErrBadRequest("DBPOLICY-AASXUPLOAD-ROUTE verified canonical package upload target required")
}

// HasAASXPackagePutGrant checks the relationship right selected by the addressed package's existence.
func (w *Writer) HasAASXPackagePutGrant(ctx context.Context) (bool, error) {
	request, ok := aasxPackageOperation(ctx, http.MethodPut)
	if !ok || strings.TrimSpace(request.Identifier) != request.Identifier {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.aasx_package_put_admission")
}

func (s *aasxPackageUpload) Read(destination []byte) (int, error) {
	if len(destination) == 0 {
		return 0, nil
	}
	if s.tx == nil {
		return 0, io.ErrClosedPipe
	}
	if s.offset >= s.size {
		return 0, io.EOF
	}
	block := s.offset / binaryChunkSize * binaryChunkSize
	if len(s.cached) == 0 || s.cachedOffset != block {
		if err := s.inspect(block); err != nil {
			return 0, err
		}
	}
	n := copy(destination, s.cached[s.offset-block:])
	s.offset += int64(n)
	return n, nil
}

func (s *aasxPackageUpload) inspect(block int64) error {
	function := s.inspection
	if function == "" {
		function = "basyx_enforcement.inspect_aasx_upload"
	}
	q, args, err := binaryUploadQuery(function, block)
	if err == nil {
		err = s.tx.QueryRowContext(s.ctx, q, args...).Scan(&s.cached)
	}
	if err != nil {
		return aasxUploadError(err)
	}
	if int64(len(s.cached)) != min(int64(binaryChunkSize), s.size-block) {
		return fmt.Errorf("DBPOLICY-AASXUPLOAD-INSPECT PostgreSQL returned an incomplete upload chunk")
	}
	s.cachedOffset = block
	return nil
}

func (s *aasxPackageUpload) Seek(offset int64, whence int) (int64, error) {
	var base int64
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = s.offset
	case io.SeekEnd:
		base = s.size
	default:
		return 0, fmt.Errorf("DBPOLICY-AASXUPLOAD-SEEK invalid upload position origin")
	}
	if s.tx == nil {
		return 0, io.ErrClosedPipe
	}
	if offset < -base || offset > math.MaxInt64-base {
		return 0, fmt.Errorf("DBPOLICY-AASXUPLOAD-SEEK invalid upload position")
	}
	s.offset = base + offset
	return s.offset, nil
}

func (s *aasxPackageUpload) Promote(context.Context, func(context.Context, *sql.Tx, int64, int64) error) error {
	return common.NewInternalServerError("DBPOLICY-AASXUPLOAD-PROMOTE package-specific association required")
}

func (s *aasxPackageUpload) Close() error {
	if s.tx == nil {
		return nil
	}
	err := s.tx.Rollback()
	s.tx = nil
	s.cached = nil
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}

type aasxNewPackage struct {
	ID       string   `json:"id"`
	FileName string   `json:"fileName"`
	Size     int64    `json:"size"`
	AASIDs   []string `json:"aasIds"`
}

// CreateAASXPackage associates the validated staged upload and records its committed validator.
func (w *Writer) CreateAASXPackage(ctx context.Context, file common.StagedUpload, id, filename string, aasIDs []string) (int64, error) {
	if upload, ok := file.(*scopedAsyncUpload); ok {
		return w.createAASXPackageFromJob(ctx, upload, id, filename, aasIDs)
	}
	stage, metadata, err := w.bindAASXUpload(ctx, file, http.MethodPost, id, filename, aasIDs)
	if err != nil {
		return 0, err
	}
	idRow, revision, err := stage.associate(ctx, metadata)
	if err != nil {
		return 0, aasxUploadError(err)
	}
	if err = stage.tx.Commit(); err != nil {
		return 0, aasxUploadError(err)
	}
	stage.tx = nil
	stage.cached = nil
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindAASXPackage, id), revision)
	return idRow, nil
}

func (w *Writer) bindAASXUpload(ctx context.Context, file common.StagedUpload, method, id, filename string, aasIDs []string) (*aasxPackageUpload, string, error) {
	stage, ok := file.(*aasxPackageUpload)
	if !ok || stage == nil || stage.writer != w || stage.tx == nil || stage.request.Method != method || (method == http.MethodPut && stage.request.Identifier != id) {
		return nil, "", common.NewInternalServerError("DBPOLICY-AASXUPLOAD-ASSOCIATE transaction-owned upload required")
	}
	metadata, err := json.Marshal(aasxNewPackage{ID: id, FileName: filename, Size: stage.size, AASIDs: aasIDs})
	if err != nil {
		return nil, "", aasxUploadError(err)
	}
	digest := sha256.Sum256(metadata)
	request := stage.request
	request.Identifier = id
	request.MutationHash = hex.EncodeToString(digest[:])
	if err = w.authorizeEnvelope(ctx, &request); err != nil {
		return nil, "", aasxUploadError(err)
	}
	if err = bind(ctx, stage.tx, w.key, request); err != nil {
		return nil, "", aasxUploadError(err)
	}
	return stage, string(metadata), nil
}

// AASXPackagePut describes the committed package row and whether it replaced a stored package.
type AASXPackagePut struct {
	DBID     int64
	FileName string
	Existed  bool
}

// PutAASXPackage applies validated staged content after checking the locked resource validator.
func (w *Writer) PutAASXPackage(ctx context.Context, file common.StagedUpload, id, filename string, aasIDs []string) (AASXPackagePut, error) {
	stage, metadata, err := w.bindAASXUpload(ctx, file, http.MethodPut, id, filename, aasIDs)
	if err != nil {
		return AASXPackagePut{}, err
	}
	target := conditional.Ref(conditional.KindAASXPackage, id)
	var expected *bool
	if conditional.EvaluatesPreconditions(ctx) {
		before, err := stage.replace(ctx, metadata, false, nil)
		if err != nil {
			return AASXPackagePut{}, aasxUploadError(err)
		}
		if err = conditional.CheckProtectedPut(ctx, target, before.Existed, before.previous); err != nil {
			return AASXPackagePut{}, err
		}
		expected = &before.Existed
	}
	written, err := stage.replace(ctx, metadata, true, expected)
	if err != nil {
		return AASXPackagePut{}, aasxUploadError(err)
	}
	if err = conditional.CommitProtectedPut(ctx, stage.tx, target, written.Existed, written.previous, written.revision.Int64); err != nil {
		return AASXPackagePut{}, err
	}
	stage.tx = nil
	stage.cached = nil
	return written.AASXPackagePut, nil
}

type aasxPackagePutDecision struct {
	AASXPackagePut
	previous int64
	revision sql.NullInt64
}

func (s *aasxPackageUpload) replace(ctx context.Context, metadata string, apply bool, expected *bool) (aasxPackagePutDecision, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_aasx_package", metadata, apply, goqu.Cast(goqu.V(expected), "boolean"))).
		Select("package_db_id", "existed", "previous_revision", "revision", "resolved_filename").Prepared(true).ToSQL()
	if err != nil {
		return aasxPackagePutDecision{}, err
	}
	var decision aasxPackagePutDecision
	var id sql.NullInt64
	var filename sql.NullString
	err = s.tx.QueryRowContext(ctx, q, args...).Scan(&id, &decision.Existed, &decision.previous, &decision.revision, &filename)
	decision.DBID, decision.FileName = id.Int64, filename.String
	return decision, err
}

func (s *aasxPackageUpload) associate(ctx context.Context, metadata string) (int64, int64, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.create_aasx_package", metadata)).
		Select("package_db_id", "revision").Prepared(true).ToSQL()
	if err != nil {
		return 0, 0, err
	}
	var id, revision int64
	err = s.tx.QueryRowContext(ctx, q, args...).Scan(&id, &revision)
	return id, revision, err
}

func aasxUploadError(err error) error {
	switch {
	case common.IsErrPayloadTooLarge(err), common.IsInternalServerError(err):
		return err
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("DBPOLICY-AASXUPLOAD-DENIED package write denied")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("DBPOLICY-AASXUPLOAD-PROFILE unqualified package write policy or storage")
	case common.IsPostgresUniqueViolation(err):
		return common.NewErrConflict("AASXFS-PUTPACKAGE-CONFLICT packageId already exists")
	default:
		return common.NewInternalServerError("DBPOLICY-AASXUPLOAD-EXEC " + err.Error())
	}
}
