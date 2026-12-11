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

package abacpolicy

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/doug-martin/goqu/v9"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
)

type historicalDraft struct {
	version    int64
	configured []byte
}

// AttestHistoricalDraftsTx verifies staged source and ordered policy rules during coordinated cutover.
func AttestHistoricalDraftsTx(ctx context.Context, tx *sql.Tx, scope string) error {
	router := chi.NewRouter()
	var last int64
	for {
		drafts, err := historicalDraftsAfter(ctx, tx, scope, last)
		if err != nil {
			return err
		}
		if len(drafts) == 0 {
			return nil
		}
		for _, draft := range drafts {
			materialized, problem := auth.MaterializeABACPolicy(draft.configured, router, "")
			if err := attestHistoricalDraft(ctx, tx, scope, draft.version, materialized, problem); err != nil {
				return err
			}
			last = draft.version
		}
	}
}

func historicalDraftsAfter(ctx context.Context, tx *sql.Tx, scope string, last int64) ([]historicalDraft, error) {
	q, args, err := goqu.Dialect("postgres").From("abac_policy_versions").Select("version_id", "configured_policy_json").
		Where(goqu.C("service_scope").Eq(scope), goqu.C("status").Eq(StatusStaged), goqu.C("version_id").Gt(last)).
		Order(goqu.C("version_id").Asc()).Limit(64).ForNoKeyUpdate(goqu.Wait).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("ABACPOLICY-ATTEST-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("ABACPOLICY-ATTEST-READ: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var drafts []historicalDraft
	for rows.Next() {
		var draft historicalDraft
		if err := rows.Scan(&draft.version, &draft.configured); err != nil {
			return nil, fmt.Errorf("ABACPOLICY-ATTEST-SCAN: %w", err)
		}
		drafts = append(drafts, draft)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ABACPOLICY-ATTEST-ROWS: %w", err)
	}
	return drafts, nil
}

func attestHistoricalDraft(ctx context.Context, tx *sql.Tx, scope string, id int64, materialized auth.MaterializedABACPolicy, problem error) error {
	var expected, failure *string
	if problem != nil {
		message := problem.Error()
		failure = &message
	} else {
		document, err := materializationDocument(materialized)
		if err != nil {
			return fmt.Errorf("ABACPOLICY-ATTEST-MATERIALIZATION: %w", err)
		}
		expected = &document
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.attest_migrated_draft",
		scope, id, goqu.Cast(goqu.V(expected), "jsonb"), failure)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-ATTEST-WRITE: %w", err)
	}
	return nil
}
