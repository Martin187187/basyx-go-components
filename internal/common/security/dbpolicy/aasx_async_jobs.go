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
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

const aasxAsyncCollection = "/packages-async"

type signedUploadJobs struct {
	signedDescriptorJobs
	path string
}

type scopedUploadJobs struct {
	Manager *asyncjob.Manager
	store   *signedUploadJobs
}

type scopedUploadManager func(context.Context, int, func(string) asyncjob.RecordStore) (*asyncjob.Manager, error)

// AASXAsyncJobs keeps the upload handle and its stage inside the scoped queue.
type AASXAsyncJobs struct{ *scopedUploadJobs }

// EnvironmentAsyncJobs keeps the upload handle and its stage inside the scoped queue.
type EnvironmentAsyncJobs struct{ *scopedUploadJobs }

// NewAASXAsyncJobs binds a worker and its capacity to the protected writer scope.
func (w *Writer) NewAASXAsyncJobs(ctx context.Context, capacity int) (*AASXAsyncJobs, error) {
	jobs, err := w.newScopedUploadJobs(ctx, asyncjob.AASXUploadJobs, aasxAsyncCollection, capacity, asyncjob.NewScopedAASXUploadManager)
	if err != nil {
		return nil, err
	}
	return &AASXAsyncJobs{jobs}, nil
}

// NewEnvironmentAsyncJobs binds Environment background imports to their own scoped queue.
func (w *Writer) NewEnvironmentAsyncJobs(ctx context.Context, capacity int) (*EnvironmentAsyncJobs, error) {
	jobs, err := w.newScopedUploadJobs(ctx, asyncjob.EnvironmentUploadJobs, EnvironmentAsyncUploadPath, capacity, asyncjob.NewScopedEnvironmentUploadManager)
	if err != nil {
		return nil, err
	}
	return &EnvironmentAsyncJobs{jobs}, nil
}

func (w *Writer) newScopedUploadJobs(ctx context.Context, managerKey, path string, capacity int, newManager scopedUploadManager) (*scopedUploadJobs, error) {
	jobs := &scopedUploadJobs{}
	manager, err := newManager(ctx, capacity, func(worker string) asyncjob.RecordStore {
		jobs.store = &signedUploadJobs{signedDescriptorJobs: signedDescriptorJobs{writer: w, manager: managerKey, worker: worker}, path: path}
		return jobs.store
	})
	if err != nil {
		return nil, err
	}
	jobs.Manager = manager
	return jobs, nil
}

func (s *signedUploadJobs) CreateTx(ctx context.Context, tx *sql.Tx, handle string, job asyncjob.Record) error {
	request, err := s.envelope(ctx, descriptorJobCommand{Action: "start", Manager: job.ManagerKey, Handle: handle, Owner: job.OwnerKey, State: &job})
	if err != nil {
		return err
	}
	request.PackageUploadMaximum = common.UploadMaxSizeBytesFromContext(ctx)
	if err = bind(ctx, tx, s.writer.key, request); err != nil {
		return err
	}
	_, count, err := executeScopedJob(ctx, tx)
	if err != nil {
		return aasxUploadError(err)
	}
	if count != 1 {
		return fmt.Errorf("DBPOLICY-AASXJOB-START upload handle was not created")
	}
	return nil
}

func (*signedUploadJobs) TransitionTx(context.Context, *sql.Tx, string, string, string, asyncjob.Record, time.Time) (bool, error) {
	return false, fmt.Errorf("DBPOLICY-AASXJOB-TRANSITION promotion completes the upload in PostgreSQL")
}

// Accept transfers a fully staged upload to a signed job while keeping the large object private.
func (jobs *AASXAsyncJobs) Accept(ctx context.Context, file common.StagedUpload, options asyncjob.StartOptions, name string, aasIDs []string) (string, common.StagedUpload, error) {
	identifiers, err := json.Marshal(aasIDs)
	if err != nil {
		return "", nil, aasxUploadError(err)
	}
	options.Metadata = map[string]string{"fileName": name, "aasIds": string(identifiers)}
	return jobs.accept(ctx, file, options)
}

// Accept transfers the signed Environment stage and creates its pollable job in one transaction.
func (jobs *EnvironmentAsyncJobs) Accept(ctx context.Context, file common.StagedUpload, options asyncjob.StartOptions, name, contentType string) (string, common.StagedUpload, error) {
	options.Metadata = map[string]string{"fileName": name, "contentType": contentType}
	return jobs.accept(ctx, file, options)
}

func (jobs *scopedUploadJobs) accept(ctx context.Context, file common.StagedUpload, options asyncjob.StartOptions) (string, common.StagedUpload, error) {
	stage, ok := file.(*aasxPackageUpload)
	if !ok || stage == nil || stage.tx == nil || stage.request.Path != jobs.store.path || stage.writer != jobs.store.writer {
		return "", nil, common.NewInternalServerError("DBPOLICY-UPLOADJOB-STAGE valid staged upload required")
	}
	handle, err := jobs.Manager.StartTx(ctx, stage.tx, auth.ScopedJobOwnerKey(auth.ClaimsFromContext(ctx)), options)
	if err != nil {
		return "", nil, err
	}
	if err = stage.tx.Commit(); err != nil {
		return "", nil, aasxUploadError(err)
	}
	stage.tx = nil
	stage.cached = nil
	return handle, &scopedAsyncUpload{ctx: ctx, store: jobs.store, handle: handle, size: stage.size}, nil
}

// HasAASXAsyncReadGrant defers the exact status or result read to the scoped job rules.
func (w *Writer) HasAASXAsyncReadGrant(ctx context.Context) (bool, error) {
	return w.hasAsyncUploadReadGrant(ctx, aasxAsyncCollection, "basyx_enforcement.aasx_async_job_read_admission")
}

// HasEnvironmentAsyncReadGrant checks the scoped job read prerequisite on the ordinary poll route.
func (w *Writer) HasEnvironmentAsyncReadGrant(ctx context.Context) (bool, error) {
	return w.hasAsyncUploadReadGrant(ctx, EnvironmentAsyncUploadPath, "basyx_enforcement.environment_async_job_read_admission")
}

func (w *Writer) hasAsyncUploadReadGrant(ctx context.Context, path, function string) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodGet {
		return false, nil
	}
	remainder, ok := strings.CutPrefix(op.Path, path+"/")
	if !ok {
		return false, nil
	}
	family, token, ok := strings.Cut(remainder, "/")
	if !ok || (family != "result" && family != "status") {
		return false, nil
	}
	handle, err := common.DecodeString(token)
	if err != nil || !common.MatchesResourcePath(op.Path, path+"/"+family+"/", handle, "") {
		return false, nil
	}
	request := requestEnvelope{Method: op.Method, Path: op.Path, DescriptorJob: &descriptorJobCommand{Handle: handle}}
	return w.hasMutationGrant(ctx, request, function)
}

type scopedAsyncUpload struct {
	ctx    context.Context
	store  *signedUploadJobs
	handle string
	size   int64
	reader *aasxPackageUpload
}

func (a *scopedAsyncUpload) request() requestEnvelope {
	return requestEnvelope{Method: http.MethodPost, Path: a.store.path, DescriptorJob: &descriptorJobCommand{
		Action: "work", Manager: a.store.manager, Handle: a.handle, Worker: a.store.worker}}
}

func (a *scopedAsyncUpload) Size() int64 { return a.size }

func (a *scopedAsyncUpload) openReader() error {
	if a.reader != nil {
		return nil
	}
	w := a.store.writer
	// The staged bytes stay immutable while fresh snapshots observe lease renewals.
	tx, err := w.beginOperation(a.ctx, a.request(), &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return aasxUploadError(err)
	}
	a.reader = &aasxPackageUpload{
		stagedBinaryUpload: stagedBinaryUpload{ctx: a.ctx, tx: tx, size: a.size},
		inspection:         "basyx_enforcement.inspect_aasx_async_upload",
	}
	return nil
}

func (a *scopedAsyncUpload) Read(destination []byte) (int, error) {
	if err := a.openReader(); err != nil {
		return 0, err
	}
	return a.reader.Read(destination)
}

func (a *scopedAsyncUpload) Seek(offset int64, whence int) (int64, error) {
	if err := a.openReader(); err != nil {
		return 0, err
	}
	return a.reader.Seek(offset, whence)
}

func (*scopedAsyncUpload) Promote(context.Context, func(context.Context, *sql.Tx, int64, int64) error) error {
	return common.NewInternalServerError("DBPOLICY-AASXJOB-PROMOTE package-specific association required")
}

func (a *scopedAsyncUpload) Close() error {
	if a.reader == nil {
		return nil
	}
	err := a.reader.Close()
	a.reader = nil
	return err
}

func (w *Writer) createAASXPackageFromJob(ctx context.Context, upload *scopedAsyncUpload, id, name string, aasIDs []string) (int64, error) {
	if upload == nil || upload.store.writer != w || upload.store.path != aasxAsyncCollection {
		return 0, common.NewInternalServerError("DBPOLICY-AASXJOB-WORKER protected upload worker required")
	}
	if err := upload.Close(); err != nil {
		return 0, err
	}
	metadata, err := json.Marshal(aasxNewPackage{ID: id, FileName: name, Size: upload.size, AASIDs: aasIDs})
	if err != nil {
		return 0, aasxUploadError(err)
	}
	request := upload.request()
	request.Identifier = id
	hash := sha256.Sum256(metadata)
	request.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return 0, aasxUploadError(err)
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.create_aasx_async_package", string(metadata))).Prepared(true).ToSQL()
	if err != nil {
		return 0, aasxUploadError(err)
	}
	var rowID int64
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&rowID); err != nil {
		return 0, aasxUploadError(err)
	}
	if err = tx.Commit(); err != nil {
		return 0, aasxUploadError(err)
	}
	return rowID, nil
}
