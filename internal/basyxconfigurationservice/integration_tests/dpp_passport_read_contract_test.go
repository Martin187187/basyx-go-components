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
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const escapedDPPID = "urn:pilot:escaped/a%2F"

func setDirectMemberRevision(t *testing.T, db *sql.DB, kind, id string, revision int64) {
	t.Helper()
	row := goqu.Record{"kind": kind, "identifier": id, "revision": revision}
	q, args, err := dialect.Insert("resource_revision").Rows(row).OnConflict(goqu.DoUpdate("kind,identifier", goqu.Record{"revision": revision})).Prepared(true).ToSQL()
	require.NoError(t, err)
	result, err := db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	count, err := result.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
}

func verifyDirectDPPRead(t *testing.T, legacy, guarded *scopeFixture, ref, guard string, token func(string, string, time.Time) string) {
	t.Helper()
	for _, db := range []*sql.DB{legacy.db, guarded.db} {
		for _, id := range []string{lookupDPPID, escapedDPPID} {
			setDirectMemberRevision(t, db, "aas", id, 5)
			setDirectMemberRevision(t, db, "submodel", id+"/submodels/DppMetadata", 9)
		}
	}
	signed := func(sub string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + token(sub, "passport", time.Now().Add(time.Hour))}
	}
	for _, tc := range []struct {
		sub, id, query string
		status         int
	}{
		{"viewer", lookupDPPID, "", 200}, {"viewer", escapedDPPID, "", 200}, {"viewer", lookupDPPID, "?representation=full", 200}, {"viewer", lookupDPPID, "?representation=invalid", 400},
		{"both", lookupDPPID, "", 200}, {"masked", lookupDPPID, "", 200}, {"maskedBoth", lookupDPPID, "", 200},
		{"maskedMeta", lookupDPPID, "", 200}, {"maskedShell", lookupDPPID, "", 200}, {"hiddenID", lookupDPPID, "", 404},
		{"shell", lookupDPPID, "", 404}, {"meta", lookupDPPID, "", 403}, {"cross", lookupDPPID, "", 403}, {"ungranted", lookupDPPID, "?representation=invalid", 403},
		{"viewer", "nonexistent", "", 404}, {"bothadmin", "nonexistent", "", 403}, {"viewer", "urn:pilot:external-shell", "", 404},
	} {
		t.Run("passport/"+tc.sub+"/"+tc.id+tc.query, func(t *testing.T) {
			target := "/v1/dpps/" + url.PathEscape(tc.id) + tc.query
			headers := signed(tc.sub)
			a := testenv.DoHTTP(t, http.MethodGet, ref+target, nil, headers)
			b := testenv.DoHTTP(t, http.MethodGet, guard+target, nil, headers)
			require.Equal(t, tc.status, a.Status, string(a.Body))
			require.Equal(t, tc.status, b.Status, string(b.Body))
			require.Equal(t, a.Header.Get("ETag"), b.Header.Get("ETag"))
			if tc.status != 200 {
				require.Equal(t, directDPPError(t, a.Body), directDPPError(t, b.Body))
				return
			}
			require.Equal(t, string(a.Body), string(b.Body))
			etag := b.Header.Get("ETag")
			require.Regexp(t, `^"9-[0-9a-f]{16}-[0-9a-f]{16}"$`, etag)
			headers["If-None-Match"] = etag
			for _, base := range []string{ref, guard} {
				v := testenv.DoHTTP(t, http.MethodGet, base+target, nil, headers)
				require.Equal(t, 304, v.Status, string(v.Body))
				require.Empty(t, v.Body)
				require.Equal(t, etag, v.Header.Get("ETag"))
			}
		})
	}
	headers := signed("viewer")
	target := "/v1/dpps/" + url.PathEscape(lookupDPPID)
	prior := testenv.DoHTTP(t, http.MethodGet, guard+target, nil, headers)
	for _, db := range []*sql.DB{legacy.db, guarded.db} {
		setDirectMemberRevision(t, db, "submodel", lookupDPPID+"/submodels/DppMetadata", 10)
	}
	headers["If-None-Match"] = prior.Header.Get("ETag")
	a, b := testenv.DoHTTP(t, http.MethodGet, ref+target, nil, headers), testenv.DoHTTP(t, http.MethodGet, guard+target, nil, headers)
	require.Equal(t, 200, a.Status)
	require.Equal(t, 200, b.Status)
	require.Equal(t, a.Header.Get("ETag"), b.Header.Get("ETag"))
	require.NotEqual(t, prior.Header.Get("ETag"), b.Header.Get("ETag"))
	compareCompoundDPPReads(t, ref, guard, signed)
}

func compareCompoundDPPReads(t *testing.T, ref, guard string, signed func(string) map[string]string) {
	t.Helper()
	const path = "/v1/dpps/urn:pilot:content"
	for _, tc := range []struct {
		sub, suffix     string
		legacy, guarded int
	}{
		{"viewer", "", 200, 200}, {"masked", "", 200, 503},
		{"viewer", "?representation=full", 200, 200}, {"cross", "", 403, 403},
	} {
		t.Run("compound_direct/"+tc.sub+tc.suffix, func(t *testing.T) {
			headers := signed(tc.sub)
			target := path + tc.suffix
			want := testenv.DoHTTP(t, http.MethodGet, ref+target, nil, headers)
			got := testenv.DoHTTP(t, http.MethodGet, guard+target, nil, headers)
			require.Equal(t, tc.legacy, want.Status, string(want.Body))
			require.Equal(t, tc.guarded, got.Status, string(got.Body))
			if tc.legacy == http.StatusForbidden {
				require.Equal(t, directDPPError(t, want.Body), directDPPError(t, got.Body))
			}
			if tc.guarded != http.StatusOK {
				require.Empty(t, got.Header.Get("ETag"))
				require.NotContains(t, string(got.Body), "Acme")
				return
			}
			require.Equal(t, want.Body, got.Body)
			if tc.suffix == "" {
				require.Contains(t, string(got.Body), `"urn:spec:technical":{"manufacturerName":"Acme"}`)
			} else {
				require.Contains(t, string(got.Body), `"dictionaryReference":"urn:spec:technical"`)
				require.Contains(t, string(got.Body), `"elementId":"manufacturerName"`)
				require.Contains(t, string(got.Body), `"value":"Acme"`)
			}
			require.NotContains(t, string(got.Body), `"facilityId"`)
			tag := got.Header.Get("ETag")
			require.NotEmpty(t, tag)
			require.Equal(t, want.Header.Get("ETag"), tag)
			headers["If-None-Match"] = tag
			for _, base := range []string{ref, guard} {
				cached := testenv.DoHTTP(t, http.MethodGet, base+target, nil, headers)
				require.Equal(t, http.StatusNotModified, cached.Status)
				require.Empty(t, cached.Body)
				require.Equal(t, tag, cached.Header.Get("ETag"))
			}
		})
	}
}

func directDPPError(t *testing.T, body []byte) map[string]any {
	t.Helper()
	r := httptest.NewRecorder()
	_, err := r.Write(body)
	require.NoError(t, err)
	return errorWithoutTimestamps(t, r)
}

func verifyDirectDPPBinding(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	db, err := sql.Open("pgx", policyProcessDSN(f, f.protected))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.Ex{"service_scope": "joint", "status": "active"}), &revision))
	request := map[string]any{"scope": "joint", "method": "GET", "path": "/v1/dpps/" + lookupDPPID, "identifier": lookupDPPID, "dppRepresentation": "compressed", "dppRevision": revision, "claims": map[string]string{"sub": "viewer", "iss": issuer}, "subjectKeys": []string{}}
	lookup := func(tx *sql.Tx, body, signature any) error {
		query, args, err := dialect.From(goqu.Func("basyx_enforcement.dpp_by_id", body, signature)).Select("found_shell").Prepared(true).ToSQL()
		require.NoError(t, err)
		return tx.QueryRowContext(t.Context(), query, args...).Scan(new(bool))
	}
	options := &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
	for _, tc := range []struct {
		field string
		value any
		error string
	}{
		{"scope", "beta", "ENFORCEMENT-DPP-REQUEST"}, {"method", "POST", "ENFORCEMENT-DPP-REQUEST"}, {"path", "/v1/dppsByProductId/" + lookupDPPID, "ENFORCEMENT-DPP-REQUEST"},
		{"identifier", "different", "ENFORCEMENT-DPP-REQUEST"}, {"dppRevision", revision + 1, "ENFORCEMENT-DPP-REVISION"}, {"dppRepresentation", "unqualified", "ENFORCEMENT-DPP-REPRESENTATION"},
	} {
		tx, err := db.BeginTx(t.Context(), options)
		require.NoError(t, err)
		invalid := maps.Clone(request)
		invalid[tc.field] = tc.value
		body, signature := signReadTestEnvelope(t, tx, key, invalid)
		require.ErrorContains(t, lookup(tx, body, signature), tc.error)
		require.NoError(t, tx.Rollback())
	}
	tx, err := db.BeginTx(t.Context(), options)
	require.NoError(t, err)
	body, signature := signReadTestEnvelope(t, tx, key, request)
	require.NoError(t, lookup(tx, body, signature))
	require.ErrorContains(t, lookup(tx, nil, nil), "ENFORCEMENT-DPP-REQUEST")
	require.NoError(t, tx.Rollback())
	tx, err = db.BeginTx(t.Context(), options)
	require.NoError(t, err)
	require.ErrorContains(t, lookup(tx, body, signature), "ENFORCEMENT-DPP-REQUEST")
	require.NoError(t, tx.Rollback())
	tx, err = db.BeginTx(t.Context(), options)
	require.NoError(t, err)
	body, _ = signReadTestEnvelope(t, tx, key, request)
	require.ErrorContains(t, lookup(tx, body, "invalid"), "ENFORCEMENT-DPP-REQUEST")
	require.NoError(t, tx.Rollback())
}

func verifyDPPMaskOnStandby(t *testing.T, f *scopeFixture, file, issuer string, key []byte, token string) {
	t.Helper()
	if standbyAdminDSN == "" {
		t.Skip("physical standby required; the standard Compose fixture provides one")
	}
	writer := f.service(t, f.alpha, "joint")
	actor := rebac.Principal{Issuer: issuer, Subject: "standbyMask"}
	for _, target := range []struct{ kind, table, column, id string }{
		{"aas", "aas", "aas_id", lookupDPPID}, {"submodel", "submodel", "submodel_identifier", lookupDPPID + "/submodels/DppMetadata"},
	} {
		var uid string
		require.NoError(t, readRow(t, f.db, dialect.From(target.table).Select("auth_uuid").Where(goqu.C(target.column).Eq(target.id)), &uid))
		g := grant(target.kind + ":" + uid)
		g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = actor.Subject, actor.Issuer, actor.UserKey(), "viewer"
		require.True(t, insertGrant(t, writer, g))
	}
	standby, err := url.Parse(standbyAdminDSN)
	require.NoError(t, err)
	standby.Path = f.url.Path
	waitForFixtureReplay(t, f.db, standby)
	admin := standbyDB(t, standby)
	reader := *standby
	reader.User = url.UserPassword(f.protected, "scope-integration")
	start := func() string {
		dir := t.TempDir()
		return startRestrictedDPPAt(t, f, dir, dppProcessEnvironment(t, dir, file, issuer, true), key, reader.String())
	}
	endpoint := start()
	read := func() testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, endpoint+"/v1/dpps/"+url.PathEscape(lookupDPPID), nil, map[string]string{"Authorization": "Bearer " + token})
	}
	requireField := func(result testenv.HTTPResult, present bool) {
		require.Equal(t, 200, result.Status, string(result.Body))
		var data map[string]any
		require.NoError(t, json.Unmarshal(result.Body, &data))
		_, seen := data["economicOperatorId"]
		require.Equal(t, present, seen)
	}
	requireField(read(), true)
	ctx := t.Context()
	replayControl(ctx, t, admin, "pg_wal_replay_pause")
	t.Cleanup(func() { replayControl(context.WithoutCancel(ctx), t, admin, "pg_wal_replay_resume") })
	require.Eventually(t, func() bool {
		var state string
		return readRow(t, admin, dialect.Select(goqu.Func("pg_get_wal_replay_pause_state")), &state) == nil && state == "paused"
	}, 5*time.Second, 25*time.Millisecond)
	q, args, err := dialect.Delete("rebac_grant").Where(goqu.Ex{"object_type": "submodel", "relation": "viewer", "subject_key": actor.UserKey()}).Prepared(true).ToSQL()
	require.NoError(t, err)
	changed, err := writer.ExecContext(ctx, q, args...)
	require.NoError(t, err)
	rows, err := changed.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)
	stale := read()
	require.Equal(t, 503, stale.Status, string(stale.Body))
	require.NotContains(t, string(stale.Body), "operator-123")
	endpoint = start()
	stale = read()
	require.Equal(t, 503, stale.Status, string(stale.Body))
	require.NotContains(t, string(stale.Body), "operator-123")
	replayControl(ctx, t, admin, "pg_wal_replay_resume")
	waitForFixtureReplay(t, f.db, standby)
	requireField(read(), false)
}

func verifyDPPReaderRoleDrift(t *testing.T, f *scopeFixture) {
	t.Helper()
	open := func(role, scope string) error {
		db, err := common.OpenDPPReadPool(t.Context(), common.PostgresConfig{}, policyProcessDSN(f, role), "dppapiservice", scope)
		if err != nil {
			return err
		}
		return (&common.PostgresPools{Reader: db}).Close()
	}
	require.NoError(t, open(f.protected, "joint"))
	require.ErrorContains(t, open(f.protected, "beta"), "DB-ENFORCEMENT-PAYLOAD")
	require.ErrorContains(t, open(f.reader, "joint"), "DB-ENFORCEMENT-PAYLOAD")
	for _, change := range []struct{ grant, revoke string }{{"grant_raw_column", "revoke_raw_column"}, {"grant_unlisted_read_capability", "revoke_unlisted_read_capability"}} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, change.grant))
		require.ErrorContains(t, open(f.protected, "joint"), "DB-ENFORCEMENT-PAYLOAD")
		require.NoError(t, f.executeFixture(t.Context(), f.db, change.revoke))
		require.NoError(t, open(f.protected, "joint"))
	}
}

func verifyRepeatedDPPReference(t *testing.T, legacy, guarded *scopeFixture, ref, guard, token string) {
	t.Helper()
	get := func(base string) testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, base+"/v1/dpps/"+url.PathEscape(escapedDPPID), nil, map[string]string{"Authorization": "Bearer " + token})
	}
	original := get(ref)
	require.Equal(t, 200, original.Status)
	for _, f := range []*scopeFixture{legacy, guarded} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, "duplicate_direct_dpp_metadata_reference"))
	}
	after := get(ref)
	require.Equal(t, 200, after.Status, string(after.Body))
	require.Equal(t, original.Body, after.Body)
	require.NotEqual(t, original.Header.Get("ETag"), after.Header.Get("ETag"))
	blocked := get(guard)
	require.Equal(t, 503, blocked.Status, string(blocked.Body))
	require.Empty(t, blocked.Header.Get("ETag"))
}
