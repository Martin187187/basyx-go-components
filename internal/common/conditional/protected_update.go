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

package conditional

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// CommitProtectedUpdate applies the request preconditions to revisions returned by a fixed
// database operation, then commits that transaction and publishes its resulting ETag.
func CommitProtectedUpdate(ctx context.Context, tx *sql.Tx, target ResourceRef, previous, current int64) error {
	return CommitRecordedUpdate(ctx, tx, target, previous, current, nil)
}

// CommitRecordedUpdate validates a protected mutation's preconditions, records its effects on the same
// transaction, then publishes the ETag only after the transaction commits.
func CommitRecordedUpdate(ctx context.Context, tx *sql.Tx, target ResourceRef, previous, current int64, record func() error) error {
	return commitProtectedMutation(ctx, tx, target, true, previous, &current, false, record)
}

// CheckProtectedPut tests the locked, authorized PUT state before allocating its revision.
func CheckProtectedPut(ctx context.Context, target ResourceRef, existed bool, revision int64) error {
	return checkProtectedUpsert(ctx, target, existed, revision, http.MethodPut)
}

// CheckProtectedPostUpsert tests the locked, authorized state for an addressed POST upsert.
func CheckProtectedPostUpsert(ctx context.Context, target ResourceRef, existed bool, revision int64) error {
	return checkProtectedUpsert(ctx, target, existed, revision, http.MethodPost)
}

func checkProtectedUpsert(ctx context.Context, target ResourceRef, existed bool, revision int64, method string) error {
	state := protectedWriteState(ctx)
	if state != nil && (!state.isTarget(target) || state.mode != ModeResource || state.method != method) {
		return errNotEvaluated
	}
	return evaluateProtectedWrite(state, existed, concurrencyValidator(target, revision))
}

func evaluateProtectedWrite(state *State, existed bool, previous string) error {
	if state.evaluatesWrites() {
		if state.isEvaluated() {
			return errMultipleTransactions
		}
		existing := newWriteTarget(existed, previous, state.addressedExistence())
		if err := evaluateWrite(state.conds, existing, state.requireIfMatch); err != nil {
			state.setFailure(err)
			return err
		}
	}
	return nil
}

// CommitProtectedPut evaluates preconditions against the locked upsert and preserves the revision of an identical replacement.
func CommitProtectedPut(ctx context.Context, tx *sql.Tx, target ResourceRef, existed bool, previous, current int64) error {
	return commitProtectedMutation(ctx, tx, target, existed, previous, &current, existed, nil)
}

// CommitProtectedDelete locks the authorized target before testing a conditional request.
// An unconditional request can delete and return the locked revision in a single call.
func CommitProtectedDelete(ctx context.Context, tx *sql.Tx, target ResourceRef, apply func(remove bool) (int64, error)) error {
	if tx == nil || apply == nil {
		return errors.New("COMMON-CONDREQ-DELETE-TX a transaction and delete operation are required")
	}
	defer func() { _ = tx.Rollback() }()
	check := stateFromContext(ctx).evaluatesWrites()
	previous, err := apply(!check)
	if err != nil {
		return err
	}
	var remove func() error
	if check {
		remove = func() error {
			_, err := apply(true)
			return err
		}
	}
	return commitProtectedMutation(ctx, tx, target, true, previous, nil, false, remove)
}

func commitProtectedMutation(ctx context.Context, tx *sql.Tx, target ResourceRef, existed bool, previous int64, current *int64, allowUnchanged bool, beforeCommit func() error) error {
	if tx == nil {
		return errors.New("COMMON-CONDREQ-PROTECTED-NILTX active mutation transaction required")
	}
	defer func() { _ = tx.Rollback() }()
	if target.Identifier == "" || previous < 0 ||
		current != nil && (*current < previous || *current == previous && !allowUnchanged) {
		return errors.New("COMMON-CONDREQ-PROTECTED-REVISION invalid protected mutation revisions")
	}
	var tag string
	if current != nil {
		tag = ConcurrencyETag(target, *current)
	}
	return commitProtectedValidators(ctx, tx, target, existed, current == nil, concurrencyValidator(target, previous), tag, beforeCommit)
}

// CommitProtectedCompositeUpdate commits an authorized mutation or no-op and records its final composite validator.
func CommitProtectedCompositeUpdate(ctx context.Context, tx *sql.Tx, target ResourceRef, previous, current string) error {
	if tx == nil {
		return errors.New("COMMON-CONDREQ-PROTECTED-NILTX active mutation transaction required")
	}
	defer func() { _ = tx.Rollback() }()
	if target.Kind != KindDPP || target.Identifier == "" || previous == "" || current == "" {
		return errors.New("COMMON-CONDREQ-COMPOSITE invalid protected composite validators")
	}
	tag := ""
	if EvaluatesPreconditions(ctx) {
		tag = quote(current)
	}
	return commitProtectedValidators(ctx, tx, target, true, false, previous, tag, nil)
}

// CommitProtectedCompositeDelete commits a checked DPP deletion and suppresses a successor ETag.
func CommitProtectedCompositeDelete(ctx context.Context, tx *sql.Tx, target ResourceRef, previous string) error {
	if tx == nil || target.Kind != KindDPP || target.Identifier == "" || previous == "" {
		return errors.New("COMMON-CONDREQ-COMPOSITEDELETE invalid protected composite deletion")
	}
	defer func() { _ = tx.Rollback() }()
	return commitProtectedValidators(ctx, tx, target, true, true, previous, "", nil)
}

func commitProtectedValidators(ctx context.Context, tx *sql.Tx, target ResourceRef, existed, deleting bool, previous, tag string, beforeCommit func() error) error {
	state := protectedWriteState(ctx)
	if state != nil && (!state.isTarget(target) || state.mode != ModeResource || isSafeMethod(state.method) || (state.method == http.MethodDelete) != deleting) {
		return errNotEvaluated
	}
	if err := evaluateProtectedWrite(state, existed, previous); err != nil {
		return err
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if state != nil {
		state.recordCommit(state.evaluatesWrites(), tag)
	}
	return nil
}

func protectedWriteState(ctx context.Context) *State {
	state := stateFromContext(ctx)
	if state != nil && state.mode == ModeExcluded {
		return nil
	}
	return state
}

// CheckRecordedUpdate evaluates a private recorder's original HTTP preconditions against the locked resource.
func CheckRecordedUpdate(headers http.Header, requireMatch bool, target ResourceRef, revision int64) error {
	exists := true
	return evaluateWrite(parseConditions(headers), newWriteTarget(true, concurrencyValidator(target, revision), &exists), requireMatch)
}

// RecorderCondition returns the conditional failure stored with a delegated mutation receipt.
func RecorderCondition(err error) string {
	if !IsPreconditionError(err) {
		return ""
	}
	switch {
	case IsPreconditionRequired(err):
		return "if-match-required"
	case strings.HasPrefix(err.Error(), "COMMON-CONDREQ-IFNONEMATCH "):
		return "if-none-match"
	default:
		return "if-match"
	}
}

// RecordDelegatedUpdate applies an authenticated recorder's persisted outcome to the public conditional response.
func RecordDelegatedUpdate(ctx context.Context, ref ResourceRef, tag, condition string) error {
	state := stateFromContext(ctx)
	if state == nil || state.mode != ModeResource || !state.isTarget(ref) || state.method != http.MethodPatch {
		return errNotEvaluated
	}
	var failure error
	switch condition {
	case "if-match":
		failure = errIfMatchFailed()
	case "if-none-match":
		failure = errIfNoneMatchFailed()
	case "if-match-required":
		failure = errIfMatchRequired()
	case "":
		revisionString, _, ok := strings.Cut(strings.Trim(tag, `"`), "-")
		revision, err := strconv.ParseInt(revisionString, 10, 64)
		if !ok || err != nil || revision < 0 || tag != ConcurrencyETag(ref, revision) {
			return errNotEvaluated
		}
		state.recordCommit(state.evaluatesWrites(), tag)
		return nil
	default:
		return errNotEvaluated
	}
	state.setFailure(failure)
	return failure
}
