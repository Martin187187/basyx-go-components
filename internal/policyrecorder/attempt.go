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

package policyrecorder

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	sme "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
)

var dialect = goqu.Dialect("postgres")
var uncertain = result{state: "unresolved", status: http.StatusServiceUnavailable}

type receipt struct {
	state      string
	status     sql.NullInt32
	tag, lease sql.NullString
	detail     sql.NullString
}

func (h *handler) begin(ctx context.Context, a attempt) (*sql.Tx, error) {
	return h.writer.BeginRecording(ctx, a.path, a.identifier, a.property, a.value, a.id, a.digest, h.profile)
}

func (h *handler) lookup(ctx context.Context, a attempt, reserve bool) (receipt, error) {
	var saved receipt
	tx, err := h.begin(ctx, a)
	if err != nil {
		return saved, err
	}
	defer func() { _ = tx.Rollback() }()
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.recorder_attempt", reserve)).Select("disposition", "status", "etag", "lease", "condition_code").Prepared(true).ToSQL()
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&saved.state, &saved.status, &saved.tag, &saved.lease, &saved.detail)
	}
	if err != nil {
		return saved, fmt.Errorf("RECORDER-ATTEMPT-LOOKUP: %w", err)
	}
	return saved, tx.Commit()
}

func (h *handler) execute(ctx context.Context, a attempt) result {
	saved, err := h.lookup(ctx, a, true)
	if err != nil {
		return uncertain
	}
	switch saved.state {
	case "reserved":
		return h.mutate(ctx, a, saved.lease.String)
	case "conflict":
		return result{state: "conflict", status: http.StatusConflict}
	default:
		return saved.response()
	}
}

func (r receipt) response() result {
	if r.state != "complete" || !r.status.Valid {
		return uncertain
	}
	return result{state: "complete", status: int(r.status.Int32), tag: r.tag.String, condition: r.detail.String}
}

func (h *handler) mutate(ctx context.Context, a attempt, lease string) result {
	tx, err := h.begin(ctx, a)
	if err != nil {
		return uncertain
	}
	defer func() { _ = tx.Rollback() }()
	if err = call(ctx, tx, "basyx_enforcement.recorder_claim", lease); err != nil {
		return uncertain
	}
	before, err := h.historyHead(ctx, tx)
	var revision sme.PropertyMutationRevision
	if err == nil {
		revision, err = sme.PatchProtectedPropertyValue(ctx, tx, a.identifier, a.property, a.value)
	}
	ref := conditional.Ref(conditional.KindSubmodel, a.identifier)
	if err == nil {
		err = conditional.CheckRecordedUpdate(a.header, h.requireMatch, ref, revision.Previous)
	}
	if err == nil && h.profile == "audit-snapshot" {
		err = appendHistory(ctx, tx, a.identifier, before)
	}
	if err != nil {
		if rollback := tx.Rollback(); rollback != nil {
			return uncertain
		}
		return h.reject(ctx, a, lease, err)
	}
	tag := conditional.ConcurrencyETag(ref, revision.Current)
	if err = call(ctx, tx, "basyx_enforcement.recorder_finish", http.StatusNoContent, tag, lease); err != nil {
		return uncertain
	}
	if err = tx.Commit(); err != nil {
		slog.WarnContext(ctx, "checking private mutation after ambiguous database commit", "error.code", "RECORDER-ATTEMPT-COMMIT", "attempt_id", a.id, "scope", h.scope)
		return h.resolve(ctx, a)
	}
	return result{state: "complete", status: http.StatusNoContent, tag: tag}
}

func mutationStatus(err error) int {
	var condition *conditional.PreconditionError
	switch {
	case errors.As(err, &condition):
		return condition.HTTPStatus()
	case common.IsErrNotFound(err):
		return http.StatusNotFound
	case common.IsErrBadRequest(err):
		return http.StatusBadRequest
	case common.IsErrConflict(err):
		return http.StatusConflict
	case common.IsErrDenied(err):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}

func (h *handler) reject(ctx context.Context, a attempt, lease string, cause error) result {
	status := mutationStatus(cause)
	detail := conditional.RecorderCondition(cause)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	tx, err := h.begin(cleanup, a)
	if err != nil {
		return uncertain
	}
	defer func() { _ = tx.Rollback() }()
	if err = call(cleanup, tx, "basyx_enforcement.recorder_finish", status, sql.NullString{String: detail, Valid: detail != ""}, lease); err != nil {
		return uncertain
	}
	if err = tx.Commit(); err != nil {
		return h.resolve(cleanup, a)
	}
	return result{state: "complete", status: status, condition: detail}
}

func (h *handler) resolve(ctx context.Context, a attempt) result {
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	saved, err := h.lookup(check, a, false)
	if err != nil {
		return uncertain
	}
	return saved.response()
}

func call(ctx context.Context, tx *sql.Tx, fn string, args ...any) error {
	q, params, err := dialect.Select(goqu.Func(fn, args...)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, params...)
	}
	if err != nil {
		return fmt.Errorf("RECORDER-ATTEMPT-OPERATION: %w", err)
	}
	return nil
}
