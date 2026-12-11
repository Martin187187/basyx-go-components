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
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/doug-martin/goqu/v9/exp"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

type dppToken func(string, string, time.Time) string

func dppHeaders(token dppToken, subject string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token(subject, "passport", time.Now().Add(time.Hour))}
}

func beginDPPFixtureBarrier(t *testing.T, f *scopeFixture) *sql.Tx {
	t.Helper()
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func dppChangeAsync(t *testing.T, endpoint, body string, headers map[string]string) <-chan testenv.HTTPResult {
	t.Helper()
	out := make(chan testenv.HTTPResult, 1)
	go func() { out <- testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(body), headers) }()
	return out
}

func waitForDPPDatabaseBlock(t *testing.T, f *scopeFixture, role string, out <-chan testenv.HTTPResult) {
	t.Helper()
	waitForDPPDatabaseLock(t, f, role, 0, out)
}

func waitForDPPDatabaseLock(t *testing.T, f *scopeFixture, role string, blocker int, out <-chan testenv.HTTPResult) {
	t.Helper()
	q := dialect.From("pg_stat_activity").Select(goqu.COUNT("*")).Where(goqu.C("datname").Eq(goqu.Func("current_database")), goqu.C("usename").Eq(role), goqu.C("wait_event_type").Eq("Lock"))
	if blocker != 0 {
		q = q.Where(goqu.L("? = ANY(?)", blocker, goqu.Func("pg_catalog.pg_blocking_pids", goqu.C("pid"))))
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case res := <-out:
			t.Fatalf("ordinary mutation completed before its database dependency was released: HTTP %d %s", res.Status, res.Body)
		default:
		}
		var n int
		require.NoError(t, readRow(t, f.db, q, &n))
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ordinary mutation did not wait for its database dependency")
}

func holdDPPPropertyUpdate(t *testing.T, f *scopeFixture) *sql.Tx {
	t.Helper()
	barrier := beginDPPFixtureBarrier(t, f)
	q, args, err := dialect.Select(goqu.Func("pg_catalog.pg_advisory_xact_lock", goqu.Func("hashtextextended", "test:dpp:hold", int64(0)))).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = barrier.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	return barrier
}

func verifyDPPNativeDependencyLocks(t *testing.T, f *scopeFixture, endpoint, native string, token dppToken) {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "hold_dpp_property_write"))
	barrier := holdDPPPropertyUpdate(t, f)
	reader := dppHeaders(token, "reviewer")
	prior := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, prior.Status)
	writer := dppHeaders(token, "updateOnly")
	writer["If-Match"] = prior.Header.Get("ETag")
	candidate := dppChangeAsync(t, endpoint, `{"facilityId":"test-hold-dpp-write"}`, writer)
	waitForDPPDatabaseBlock(t, f, f.old, candidate)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "verify_dpp_locked_dependencies"))
	path := "/submodels/" + common.EncodeString(facilityTestID+"/submodels/DppMetadata") + "/submodel-elements/facilityId/$value"
	denied := testenv.DoHTTP(t, http.MethodPatch, native+path, []byte(`"denied"`), reader)
	require.Equal(t, 403, denied.Status, string(denied.Body))
	other := dppChangeAsync(t, native+path, `"native-after-commit"`, dppHeaders(token, "nativeEditor"))
	waitForDPPDatabaseBlock(t, f, f.beta, other)
	require.NoError(t, barrier.Commit())
	changed := <-candidate
	require.Equal(t, 200, changed.Status, string(changed.Body))
	require.Contains(t, string(changed.Body), "test-hold-dpp-write")
	afterNative := <-other
	require.Equal(t, 204, afterNative.Status, string(afterNative.Body))
	current := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, current.Status, string(current.Body))
	require.Contains(t, string(current.Body), "native-after-commit")
	require.Regexp(t, `^"[0-9]+-[0-9a-f]{16}"$`, changed.Header.Get("ETag"))
	require.NotContains(t, current.Header.Get("ETag"), strings.Trim(changed.Header.Get("ETag"), `"`))
}

func verifyDPPConcurrentNativePrestate(t *testing.T, f *scopeFixture, endpoint string, token dppToken) {
	t.Helper()
	reviewer := dppHeaders(token, "reviewer")
	admin := f.db
	for _, tc := range []struct {
		name               string
		conditional, extra bool
		status             int
	}{{"unconditional-stale", false, false, 409}, {"conditional-stale", true, false, 412}, {"committed-new-member", true, true, 503}} {
		t.Run(tc.name, func(t *testing.T) {
			prior := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reviewer)
			require.Equal(t, 200, prior.Status)
			barrier := beginDPPFixtureBarrier(t, f)
			if tc.extra {
				require.NoError(t, f.executeFixture(t.Context(), barrier, "insert_dpp_member_before_change"))
			} else {
				q, a, e := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(facilityTestID + "/submodels/DppMetadata")).ForUpdate(exp.Wait).Prepared(true).ToSQL()
				require.NoError(t, e)
				var id int64
				require.NoError(t, barrier.QueryRowContext(t.Context(), q, a...).Scan(&id))
				q, a, e = dialect.Update("resource_revision").Set(goqu.Record{"revision": goqu.Func("nextval", "public.basyx_resource_revision_seq")}).Where(goqu.Ex{"kind": "submodel", "identifier": facilityTestID + "/submodels/DppMetadata"}).Prepared(true).ToSQL()
				require.NoError(t, e)
				_, e = barrier.ExecContext(t.Context(), q, a...)
				require.NoError(t, e)
			}
			writer := dppHeaders(token, "updateOnly")
			if tc.conditional {
				writer["If-Match"] = prior.Header.Get("ETag")
			}
			out := dppChangeAsync(t, endpoint, `{"facilityId":"must-rollback"}`, writer)
			waitForDPPDatabaseBlock(t, f, f.old, out)
			require.NoError(t, barrier.Commit())
			result := <-out
			require.Equal(t, tc.status, result.Status, string(result.Body))
			if tc.extra {
				require.NoError(t, f.executeFixture(t.Context(), admin, "clean_dpp_extra_member"))
			}
			after := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reviewer)
			require.Equal(t, 200, after.Status)
			require.JSONEq(t, string(prior.Body), string(after.Body))
		})
	}
}

func verifyDPPAbsentRevisions(t *testing.T, f *scopeFixture, endpoint string, token dppToken) {
	t.Helper()
	targets := goqu.Or(goqu.Ex{"kind": "aas", "identifier": facilityTestID}, goqu.Ex{"kind": "submodel", "identifier": facilityTestID + "/submodels/DppMetadata"})
	q, a, e := dialect.Delete("resource_revision").Where(targets).Prepared(true).ToSQL()
	require.NoError(t, e)
	_, e = f.db.ExecContext(t.Context(), q, a...)
	require.NoError(t, e)
	reader := dppHeaders(token, "reviewer")
	prior := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, prior.Status)
	require.Regexp(t, `^"0-[0-9a-f]{16}-[0-9a-f]{16}"$`, prior.Header.Get("ETag"))
	writer := dppHeaders(token, "updateOnly")
	writer["If-Match"] = `"1-0000000000000000"`
	invalid := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"must-rollback"}`), writer)
	require.Equal(t, 412, invalid.Status)
	var n int
	require.NoError(t, readRow(t, f.db, dialect.From("resource_revision").Select(goqu.COUNT("*")).Where(targets), &n))
	require.Zero(t, n)
	writer["If-Match"] = prior.Header.Get("ETag")
	valid := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"historical-valid"}`), writer)
	require.Equal(t, 200, valid.Status, string(valid.Body))
	require.NoError(t, readRow(t, f.db, dialect.From("resource_revision").Select("revision").Where(goqu.Ex{"kind": "aas", "identifier": facilityTestID}), &n))
	require.Zero(t, n)
	got := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, got.Status)
	require.JSONEq(t, string(valid.Body), string(got.Body))
	require.NotEqual(t, prior.Header.Get("ETag"), got.Header.Get("ETag"))
}

func verifyDPPForeignKeyReadiness(t *testing.T, f *scopeFixture, endpoint string, token dppToken) {
	t.Helper()
	reviewer := dppHeaders(token, "reviewer")
	before := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reviewer)
	require.Equal(t, http.StatusOK, before.Status)
	writer := dppHeaders(token, "updateOnly")
	writer["If-Match"] = before.Header.Get("ETag")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "disable_dpp_member_check"))
	defer func() { require.NoError(t, f.executeFixture(t.Context(), f.db, "enable_dpp_member_check")) }()
	failed := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"missing-fk"}`), writer)
	require.Equal(t, http.StatusServiceUnavailable, failed.Status, string(failed.Body))
	opened, err := common.OpenDPPWritePool(t.Context(), common.PostgresConfig{}, policyProcessDSN(f, f.old), "dppapiservice", "joint")
	require.ErrorContains(t, err, "DB-ENFORCEMENT-PAYLOAD")
	require.Nil(t, opened)
	after := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reviewer)
	require.Equal(t, http.StatusOK, after.Status)
	require.JSONEq(t, string(before.Body), string(after.Body))
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "enable_dpp_member_check"))
	resumed := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"restored-fk"}`), writer)
	require.Equal(t, http.StatusOK, resumed.Status, string(resumed.Body))
}
