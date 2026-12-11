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
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

var standbyAdminDSN string

func standbyDB(t *testing.T, dsn *url.URL) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func waitForFixtureReplay(t *testing.T, primary *sql.DB, standby *url.URL) {
	t.Helper()
	var lsn string
	// Fixture transactions have committed. Wait for WAL that is durable and available to the standby.
	require.NoError(t, readRow(t, primary, dialect.Select(goqu.Cast(goqu.Func("pg_current_wal_flush_lsn"), "text")), &lsn))
	db := standbyDB(t, standby)
	q := dialect.Select(goqu.Cast(goqu.Func("pg_last_wal_replay_lsn"), "pg_lsn").Gte(goqu.Cast(goqu.V(lsn), "pg_lsn")))
	require.Eventually(t, func() bool { var ready bool; return readRow(t, db, q, &ready) == nil && ready }, 10*time.Second, 25*time.Millisecond)
}

func replayControl(ctx context.Context, t *testing.T, db *sql.DB, operation string) {
	t.Helper()
	q, args, err := dialect.Select(goqu.Func(operation)).ToSQL()
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, q, args...)
	require.NoError(t, err)
}

func TestStandbyRejectsStaleOrUnfencedProtectedReads(t *testing.T) {
	if standbyAdminDSN == "" {
		t.Skip("external PostgreSQL fixture has no dedicated physical standby; standard Compose includes one")
	}
	standby, err := url.Parse(standbyAdminDSN)
	require.NoError(t, err)
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, _, guarded := guardedReadFixtureAt(t, f, standby, false)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(identifierPolicy), "initial")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	q := identifierQuery(t, "model:A", "model:B", "model:C", "model:D", "model:E")
	checkIdentifierPage(t, postIdentifierPage(ctx, guarded, "all", q, ""), []string{"model:A", "model:B"}, "model:C")

	s := *standby
	s.Path = f.url.Path
	admin := standbyDB(t, &s)
	verifyStandbyIdentity(t, f, admin)
	verifyUnfencedRead(t, f, s, q)
	replayControl(ctx, t, admin, "pg_wal_replay_pause")
	t.Cleanup(func() { replayControl(context.WithoutCancel(ctx), t, admin, "pg_wal_replay_resume") })
	require.Eventually(t, func() bool {
		var state string
		return readRow(t, admin, dialect.Select(goqu.Func("pg_get_wal_replay_pause_state")), &state) == nil && state == "paused"
	}, 5*time.Second, 25*time.Millisecond)
	_, err = publisher.ImportPolicyAndActivate(ctx, []byte(standbyRevocationPolicy), "revoke")
	require.NoError(t, err)
	var stillActive string
	require.NoError(t, readRow(t, admin, dialect.From("public.abac_policy_versions").Select("policy_id").Where(goqu.Ex{"service_scope": "alpha", "status": "active"}), &stillActive))
	require.NotEmpty(t, stillActive)
	forceStandbyReconnect(t, admin, f.protected)
	stale := postIdentifierPage(ctx, guarded, "all", q, "")
	require.Equal(t, http.StatusServiceUnavailable, stale.Code, stale.Body.String())
	require.NotContains(t, stale.Body.String(), "model:A")
	waitStart := time.Now()
	paused := postIdentifierPage(ctx, guarded, "all", q, "")
	require.Equal(t, http.StatusServiceUnavailable, paused.Code, paused.Body.String())
	require.Contains(t, paused.Body.String(), "DBPOLICY-STANDBY-")
	require.NotContains(t, paused.Body.String(), "model:A")
	require.GreaterOrEqual(t, time.Since(waitStart), 1500*time.Millisecond, "an active connection must wait for the authoritative replay position")
	var started time.Time
	require.NoError(t, readRow(t, admin, dialect.Select(goqu.Func("clock_timestamp")), &started))
	resumed := make(chan *httptest.ResponseRecorder, 1)
	go func() { resumed <- postIdentifierPage(ctx, guarded, "all", q, "") }()
	require.Eventually(t, func() bool {
		var count int
		query := dialect.From("pg_catalog.pg_stat_activity").Select(goqu.COUNT("*")).
			Where(goqu.Ex{"usename": f.protected, "application_name": "submodelrepositoryservice-protected-reader", "state": "idle", "xact_start": nil},
				goqu.C("query").Like("%standby_read_ready%"), goqu.C("query_start").Gte(started))
		return readRow(t, admin, query, &count) == nil && count > 0
	}, time.Second, 10*time.Millisecond)
	replayControl(ctx, t, admin, "pg_wal_replay_resume")
	select {
	case got := <-resumed:
		checkIdentifierPage(t, got, []string{"model:A", "model:D"}, "model:E")
	case <-time.After(5 * time.Second):
		t.Fatal("waiting protected request did not complete")
	}
}

const standbyRevocationPolicy = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"OBJECTS":[{"ROUTE":"/query/submodels"}],"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"all"}]},{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]}]}}]}}`

func forceStandbyReconnect(t *testing.T, admin *sql.DB, login string) {
	t.Helper()
	var terminated bool
	q := dialect.From("pg_catalog.pg_stat_activity").Select(goqu.Func("pg_terminate_backend", goqu.C("pid"))).
		Where(goqu.Ex{"usename": login, "application_name": "submodelrepositoryservice-protected-reader", "state": "idle"}).Limit(1)
	require.NoError(t, readRow(t, admin, q, &terminated))
	require.True(t, terminated)
}

func verifyStandbyIdentity(t *testing.T, f *scopeFixture, standby *sql.DB) {
	t.Helper()
	var fence []byte
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("basyx_enforcement.primary_read_fence")), &fence))
	for k, v := range map[string]any{"system": "other", "database": "other", "oid": "0", "lsn": "FFFF/FFFFFFFF", "timeline": 99999} {
		var fields map[string]any
		require.NoError(t, json.Unmarshal(fence, &fields))
		fields[k] = v
		raw, err := json.Marshal(fields)
		require.NoError(t, err)
		var ready bool
		require.NoError(t, readRow(t, standby, dialect.Select(goqu.Func("basyx_enforcement.standby_read_ready", string(raw))), &ready))
		require.False(t, ready, k)
	}
}

func verifyUnfencedRead(t *testing.T, f *scopeFixture, standby url.URL, query string) {
	t.Helper()
	standby.User = url.UserPassword(f.protected, "scope-integration")
	reader := standbyDB(t, &standby)
	tx, err := reader.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"method": "POST", "path": "/query/submodels", "scope": "alpha", "claims": map[string]string{"sub": "all"},
		"subjectKeys": []string{}, "query": json.RawMessage(query), "limit": 2})
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.query_submodel_ids")).ToSQL()
	require.NoError(t, err)
	var id string
	err = tx.QueryRowContext(t.Context(), q, args...).Scan(&id)
	require.ErrorContains(t, err, "ENFORCEMENT-IDQUERY-BIND")
}
