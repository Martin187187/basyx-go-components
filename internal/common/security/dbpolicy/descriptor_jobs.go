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
	"encoding/json"
	"fmt"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

type descriptorJobCommand struct {
	Action  string           `json:"action"`
	Manager string           `json:"manager"`
	Handle  string           `json:"handle,omitempty"`
	Owner   string           `json:"owner,omitempty"`
	Worker  string           `json:"worker"`
	State   *asyncjob.Record `json:"state,omitempty"`
	Expires *time.Time       `json:"expires,omitempty"`
	Before  *time.Time       `json:"before,omitempty"`
}

type signedDescriptorJobs struct {
	writer  *Writer
	manager string
	worker  string
}

// NewDescriptorJobManager keeps jobs behind the database boundary used for descriptor writes.
func (w *Writer) NewDescriptorJobManager(ctx context.Context, prefix string) (*asyncjob.Manager, error) {
	return asyncjob.NewScopedDescriptorManager(ctx, prefix, func(worker string) asyncjob.RecordStore {
		return &signedDescriptorJobs{writer: w, manager: prefix, worker: worker}
	})
}

// NewDelegatedOperationJobManager binds the scope-local handle store with the service's original retention.
func (w *Writer) NewDelegatedOperationJobManager(ctx context.Context, ttl time.Duration, capacity int) (*asyncjob.Manager, error) {
	return asyncjob.NewScopedDelegatedOperationManager(ctx, ttl, capacity, func(worker string) asyncjob.RecordStore {
		return &signedDescriptorJobs{writer: w, manager: asyncjob.DelegatedOperationJobs, worker: worker}
	})
}

func (s *signedDescriptorJobs) command(ctx context.Context, job descriptorJobCommand) (asyncjob.Record, int64, error) {
	request, err := s.envelope(ctx, job)
	if err != nil {
		return asyncjob.Record{}, 0, err
	}
	tx, err := s.writer.beginBound(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return asyncjob.Record{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	result, affected, err := executeScopedJob(ctx, tx)
	if err != nil {
		return asyncjob.Record{}, 0, err
	}
	if err = tx.Commit(); err != nil {
		return asyncjob.Record{}, 0, fmt.Errorf("DBPOLICY-DESCJOB-COMMIT: %w", err)
	}
	return result, affected, nil
}

func executeScopedJob(ctx context.Context, tx *sql.Tx) (asyncjob.Record, int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.descriptor_job")).Select("job_record", "affected").Prepared(true).ToSQL()
	if err != nil {
		return asyncjob.Record{}, 0, fmt.Errorf("DBPOLICY-DESCJOB-QUERY: %w", err)
	}
	var raw []byte
	var affected int64
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&raw, &affected); err != nil {
		return asyncjob.Record{}, 0, fmt.Errorf("DBPOLICY-DESCJOB-EXEC: %w", err)
	}
	var result asyncjob.Record
	if raw != nil {
		if err := json.Unmarshal(raw, &result); err != nil {
			return asyncjob.Record{}, 0, fmt.Errorf("DBPOLICY-DESCJOB-DECODE: %w", err)
		}
	}
	return result, affected, nil
}

func (s *signedDescriptorJobs) envelope(ctx context.Context, job descriptorJobCommand) (requestEnvelope, error) {
	if job.Manager != s.manager {
		return requestEnvelope{}, fmt.Errorf("DBPOLICY-DESCJOB-MANAGER unexpected descriptor manager")
	}
	job.Worker = s.worker
	request := requestEnvelope{Scope: s.writer.scope, Method: "JOB", Claims: auth.Claims{}, SubjectKeys: []string{},
		DescriptorJob: &job}
	if job.Owner == "" {
		return request, nil
	}
	if job.Owner != auth.ScopedJobOwnerKey(auth.ClaimsFromContext(ctx)) {
		return requestEnvelope{}, fmt.Errorf("DBPOLICY-DESCJOB-OWNER unexpected descriptor job owner")
	}
	op, ok := auth.OperationFromContext(ctx)
	if !ok {
		return requestEnvelope{}, fmt.Errorf("DBPOLICY-DESCJOB-OPERATION verified job route required")
	}
	request.Method, request.Path = op.Method, op.Path
	if s.manager == asyncjob.DelegatedOperationJobs {
		target, ok := operationDispatchRequest(ctx)
		if !ok {
			return requestEnvelope{}, common.NewErrDenied("SMREPO-OPERATION-JOB-TARGET verified operation route required")
		}
		request.Identifier, request.ElementPath, request.ShellIdentifier = target.Identifier, target.ElementPath, target.ShellIdentifier
	}
	if err := s.writer.authorizeEnvelope(ctx, &request); err != nil {
		return requestEnvelope{}, err
	}
	return request, nil
}

func (s *signedDescriptorJobs) Create(ctx context.Context, handle string, record asyncjob.Record) error {
	_, count, err := s.command(ctx, descriptorJobCommand{Action: "start", Manager: record.ManagerKey, Owner: record.OwnerKey,
		Handle: handle, State: &record})
	if err == nil && count != 1 {
		return fmt.Errorf("DBPOLICY-DESCJOB-START descriptor job was not created")
	}
	return err
}

func (s *signedDescriptorJobs) Get(ctx context.Context, handle, manager, owner string) (asyncjob.Record, bool, error) {
	record, count, err := s.command(ctx, descriptorJobCommand{Action: "get", Manager: manager, Owner: owner, Handle: handle})
	return record, count == 1, err
}

func (s *signedDescriptorJobs) Transition(ctx context.Context, handle, manager, worker string, state asyncjob.Record, expires time.Time) (bool, error) {
	if worker != s.worker {
		return false, fmt.Errorf("DBPOLICY-DESCJOB-TRANSITION unexpected Registry worker")
	}
	_, count, err := s.command(ctx, descriptorJobCommand{Action: "complete", Manager: manager, Handle: handle, State: &state, Expires: &expires})
	return count == 1, err
}

func (s *signedDescriptorJobs) RenewLease(ctx context.Context, handle, manager, worker string, expires time.Time) (bool, error) {
	if worker != s.worker {
		return false, fmt.Errorf("DBPOLICY-DESCJOB-RENEW unexpected Registry worker")
	}
	_, count, err := s.command(ctx, descriptorJobCommand{Action: "renew", Manager: manager, Handle: handle, Expires: &expires})
	return count == 1, err
}

func (s *signedDescriptorJobs) Delete(ctx context.Context, handle, manager, owner string) error {
	_, _, err := s.command(ctx, descriptorJobCommand{Action: "delete", Manager: manager, Handle: handle, Owner: owner})
	return err
}

func (s *signedDescriptorJobs) RecoverAbandoned(ctx context.Context, manager, handle, owner string, before, expires time.Time) (int64, error) {
	state := asyncjob.AbandonedJobRecord()
	_, count, err := s.command(ctx, descriptorJobCommand{Action: "recover", Manager: manager, Handle: handle, Owner: owner,
		Before: &before, Expires: &expires, State: &state})
	return count, err
}

func (s *signedDescriptorJobs) DeleteExpired(ctx context.Context, manager string, before time.Time) (int64, error) {
	_, count, err := s.command(ctx, descriptorJobCommand{Action: "cleanup", Manager: manager, Before: &before})
	return count, err
}

var _ asyncjob.RecordStore = (*signedDescriptorJobs)(nil)
