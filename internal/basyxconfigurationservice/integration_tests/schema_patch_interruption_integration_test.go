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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const (
	serviceName        = "basyxconfigurationservice"
	blockingPatchSQL   = "SELECT pg_sleep(60);"
	interruptTimeout   = 30 * time.Second
	pollInterval       = 100 * time.Millisecond
	startVersion       = "v1.0.0"
	blockedPatchTarget = "v1.0.1"
)

func TestSchemaPatchLeavesSchemaDirtyWhenMigrationSessionIsTerminated(t *testing.T) {
	runInterruptedPatch(t, func(t *testing.T, admin *sql.DB, backendPID int64, _ context.CancelFunc) {
		var terminated bool
		require.NoError(t, admin.QueryRowContext(t.Context(), "SELECT pg_terminate_backend($1)", backendPID).Scan(&terminated))
		require.True(t, terminated)
	})
}

func TestSchemaPatchLeavesSchemaDirtyWhenMigrationIsCancelled(t *testing.T) {
	runInterruptedPatch(t, func(_ *testing.T, _ *sql.DB, _ int64, cancel context.CancelFunc) {
		cancel()
	})
}

type interruptPatch func(t *testing.T, admin *sql.DB, backendPID int64, cancel context.CancelFunc)

func runInterruptedPatch(t *testing.T, interrupt interruptPatch) {
	fixture := newEmptyScopeFixture(t, false)
	admin := fixture.db
	migrationDB := openSchemaPatchDatabase(t, fixture.url.String())
	migrationCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	execCtx := &sequences.ExecutionContext{Context: migrationCtx, DB: migrationDB}
	_, err := sequences.NewSystemTable(execCtx).Execute(1)
	require.NoError(t, err)

	patchPath := filepath.Join(t.TempDir(), "blocking_patch.sql")
	require.NoError(t, os.WriteFile(patchPath, []byte(blockingPatchSQL), 0o600))
	patchResult := make(chan error, 1)
	go func() {
		_, patchErr := sequences.NewSchemaPatch(execCtx, patchPath, blockedPatchTarget).Execute(2)
		patchResult <- patchErr
	}()

	interrupt(t, admin, waitForPatchBackend(t, admin), cancel)

	select {
	case patchErr := <-patchResult:
		require.Error(t, patchErr)
	case <-time.After(interruptTimeout):
		t.Fatal("schema patch did not stop after the interruption")
	}

	requireSchemaState(t, admin, startVersion, "dirty")
	requireNoSchemaPatchAdvisoryLocks(t, admin)
}

func openSchemaPatchDatabase(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := common.OpenPostgres(t.Context(), common.PostgresConfig{DSN: dsn}, serviceName)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = db.Close()
	})
	return db
}

func waitForPatchBackend(t *testing.T, admin *sql.DB) int64 {
	t.Helper()
	var backendPID int64
	require.Eventually(t, func() bool {
		err := admin.QueryRowContext(
			t.Context(),
			"SELECT pid FROM pg_stat_activity WHERE query = $1 AND state = 'active' AND pid <> pg_backend_pid()",
			blockingPatchSQL,
		).Scan(&backendPID)
		return err == nil
	}, interruptTimeout, pollInterval, "schema patch did not start")
	return backendPID
}

func requireSchemaState(t *testing.T, admin *sql.DB, expectedVersion string, expectedState string) {
	t.Helper()
	var version, state string
	require.NoError(t, admin.QueryRowContext(t.Context(), "SELECT schema_version, state FROM basyxsystem").Scan(&version, &state))
	require.Equal(t, expectedVersion, version)
	require.Equal(t, expectedState, state)
}

func requireNoSchemaPatchAdvisoryLocks(t *testing.T, admin *sql.DB) {
	t.Helper()
	dialect := goqu.Dialect("postgres")
	databaseID := dialect.From("pg_database").Select("oid").
		Where(goqu.C("datname").Eq(goqu.Func("current_database")))
	query, args, err := dialect.From("pg_locks").Select(goqu.COUNT("*")).
		Where(goqu.C("locktype").Eq("advisory"), goqu.C("database").Eq(databaseID)).
		Prepared(true).ToSQL()
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var locks int
		err := admin.QueryRowContext(t.Context(), query, args...).Scan(&locks)
		return err == nil && locks == 0
	}, interruptTimeout, pollInterval, "schema advisory lock is still held")
}
