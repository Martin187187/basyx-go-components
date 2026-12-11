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

package integration_tests

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func TestDescriptorBulkJobsDrainBeforeCutover(t *testing.T) {
	f := newFixture(t)
	seedLegacyDescriptorJob(t, f.db, "legacy-running", "AASR-BULK", "Running", nil)
	seedLegacyDescriptorJob(t, f.db, "legacy-terminal", "DTR-BULK", "Failed", time.Now().Add(time.Hour))
	seedLegacyDescriptorJob(t, f.db, "unrelated-running", "AASX-UPLOAD", "Running", nil)
	requireLegacyDescriptorCutoverBlock(t, f)

	runLegacyDescriptorJobChange(t, f.db, dialect.Update(goqu.T("async_job")).
		Set(goqu.Record{"execution_state": "Timeout", "expires_at": time.Now().Add(-time.Hour)}).
		Where(goqu.C("handle_id").Eq("legacy-running")))
	requireLegacyDescriptorCutoverBlock(t, f)

	runLegacyDescriptorJobChange(t, f.db, dialect.Delete(goqu.T("async_job")).Where(goqu.C("handle_id").Eq("legacy-terminal")))
	require.NoError(t, f.migrate(t, f.split()...))
	require.Equal(t, 2, rowCount(t, f.db, "public.async_job"))
	var mode string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &mode))
	require.Equal(t, "migrated", mode)
	query, args, err := legacyDescriptorJob("retired-writer", "DTR-BULK", "Running", nil).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, blocked := f.db.ExecContext(t.Context(), query, args...)
	require.ErrorContains(t, blocked, "ENFORCEMENT-BULKJOBS-LEGACY")
	seedLegacyDescriptorJob(t, f.db, "unrelated-after-cutover", "AASX-UPLOAD", "Running", nil)
}

func TestDescriptorBulkCutoverWaitsForLegacyEnqueue(t *testing.T) {
	f := newFixture(t)
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	seedLegacyDescriptorJob(t, tx, "legacy-in-flight", "DTR-BULK", "Initiated", nil)

	manifest, err := json.Marshal(map[string]any{"scopes": f.split()})
	require.NoError(t, err)
	config := &sequences.ExecutionContext{DB: f.db, Context: t.Context(), Config: &common.Config{PolicyEnforcementEnabled: true}}
	migrator := sequences.NewEnforcementMigration(config, privateFile(t, t.TempDir(), "scopes.json", manifest), "")
	done := make(chan error, 1)
	go func() { _, err := migrator.Execute(0); done <- err }()

	currentDatabase := dialect.From("pg_database").Select("oid").Where(goqu.C("datname").Eq(goqu.Func("current_database")))
	waitingForJobTable := dialect.Select(goqu.Exists(dialect.From("pg_locks").Where(
		goqu.C("database").Eq(currentDatabase),
		goqu.C("relation").Eq(goqu.Cast(goqu.V("public.async_job"), "regclass")),
		goqu.C("mode").Eq("ShareRowExclusiveLock"), goqu.C("granted").IsFalse())))
	require.Eventually(t, func() bool {
		var waiting bool
		return readRow(t, f.db, waitingForJobTable, &waiting) == nil && waiting
	}, 5*time.Second, 25*time.Millisecond)
	require.NoError(t, tx.Commit())
	select {
	case err := <-done:
		require.ErrorContains(t, err, "BASYXCFG-ENFORCEMENT-BULKJOBS")
	case <-time.After(5 * time.Second):
		t.Fatal("cutover did not recheck the committed legacy enqueue")
	}
	requireLegacyDescriptorCutoverBlock(t, f)
}

func requireLegacyDescriptorCutoverBlock(t *testing.T, f *scopeFixture) {
	t.Helper()
	require.ErrorContains(t, f.migrate(t, f.split()...), "BASYXCFG-ENFORCEMENT-BULKJOBS")
	var mode string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &mode))
	require.Equal(t, "legacy", mode)
}

func legacyDescriptorJob(handle, manager, state string, expires any) *goqu.InsertDataset {
	return dialect.Insert(goqu.T("async_job")).Rows(goqu.Record{"handle_id": handle, "manager_key": manager, "job_kind": "aas-registry.bulk.create",
		"execution_state": state, "owner_key": "fixture", "worker_id": "fixture", "expires_at": expires})
}

type legacyDescriptorJobExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func seedLegacyDescriptorJob(t *testing.T, db legacyDescriptorJobExecutor, handle, manager, state string, expires any) {
	t.Helper()
	runLegacyDescriptorJobChange(t, db, legacyDescriptorJob(handle, manager, state, expires))
}

func runLegacyDescriptorJobChange(t *testing.T, db legacyDescriptorJobExecutor, change interface{ ToSQL() (string, []any, error) }) {
	t.Helper()
	q, args, err := change.ToSQL()
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
}
