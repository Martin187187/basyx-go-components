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
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func elementLookupTestRules() []map[string]any {
	const path = elementDPPRoute + "/elements/*"
	const value = "$sme.Pressure#value"
	const property = "$sme.Pressure"
	var rules []map[string]any
	for _, item := range []struct{ actor, fragment string }{
		{"readElement", ""}, {"hiddenValue", value}, {"standbyElement", value}, {"hiddenStructure", property}, {"hideSemantic", "$sme.Pressure#semanticId"},
		{"splitRead", value}, {"splitRead", property}, {"restoreRead", property}, {"restoreRead", value}, {"restoreRead", ""},
	} {
		rules = append(rules, elementReadTestRule(item.actor, path, item.fragment))
	}
	return rules
}

func readDPPElementResponse(t *testing.T, endpoint, path, actor, tag string, token dppToken) testenv.HTTPResult {
	t.Helper()
	headers := dppHeaders(token, actor)
	if tag != "" {
		headers["If-None-Match"] = tag
	}
	return testenv.DoHTTP(t, http.MethodGet, endpoint+path, nil, headers)
}

func verifyDPPElementReads(t *testing.T, ref, guarded string, token dppToken) {
	t.Helper()
	const full = `{"dictionaryReference":"urn:example:pressure","elementId":"Pressure","objectType":"SingleValuedDataElement","value":"initial","valueDataType":"xsd:string"}` + "\n"
	const hidden = `{"dictionaryReference":"urn:example:pressure","elementId":"Pressure","objectType":"SingleValuedDataElement","value":"","valueDataType":"xsd:string"}` + "\n"
	const noDictionary = `{"elementId":"Pressure","objectType":"SingleValuedDataElement","value":"initial","valueDataType":"xsd:string"}` + "\n"
	const scalar = `"initial"` + "\n"
	for _, tc := range []struct{ actor, rep, legacy, protected string }{
		{"readElement", "compressed", scalar, scalar}, {"readElement", "full", full, full},
		{"hiddenValue", "compressed", "", ""}, {"hiddenValue", "full", hidden, hidden},
		{"hideSemantic", "full", noDictionary, noDictionary}, {"splitRead", "compressed", scalar, ""}, {"splitRead", "full", full, hidden},
		{"restoreRead", "full", full, full},
	} {
		t.Run(tc.actor+"_"+tc.rep, func(t *testing.T) {
			path := elementPatchPath() + "?representation=" + tc.rep
			before := readDPPElementResponse(t, ref, path, tc.actor, "", token)
			require.Equal(t, 200, before.Status, string(before.Body))
			require.Equal(t, tc.legacy, string(before.Body))
			legacyTag := before.Header.Get("ETag")
			require.NotEmpty(t, legacyTag)
			expect := 304
			if tc.legacy != tc.protected {
				expect = 200
			}
			previous := readDPPElementResponse(t, guarded, path, tc.actor, legacyTag, token)
			require.Equal(t, expect, previous.Status, string(previous.Body))
			now := readDPPElementResponse(t, guarded, path, tc.actor, "", token)
			require.Equal(t, 200, now.Status, string(now.Body))
			require.Equal(t, tc.protected, string(now.Body))
			current := now.Header.Get("ETag")
			require.NotEmpty(t, current)
			require.Equal(t, tc.legacy == tc.protected, legacyTag == current)
			replay := readDPPElementResponse(t, guarded, path, tc.actor, current, token)
			require.Equal(t, 304, replay.Status, string(replay.Body))
			require.Empty(t, replay.Body)
			require.Equal(t, current, replay.Header.Get("ETag"))
		})
	}
	for _, tc := range []struct {
		actor, path string
		status      int
	}{
		{"hiddenStructure", elementPatchPath(), 404}, {"notGranted", elementPatchPath(), 403},
		{"readElement", strings.Replace(elementPatchPath(), "Pressure", "Absent", 1), 404},
	} {
		before := readDPPElementResponse(t, ref, tc.path, tc.actor, "*", token)
		now := readDPPElementResponse(t, guarded, tc.path, tc.actor, "*", token)
		require.Equal(t, tc.status, before.Status, string(before.Body))
		require.Equal(t, before.Status, now.Status, string(now.Body))
		require.Equal(t, directDPPError(t, before.Body), directDPPError(t, now.Body))
		require.Empty(t, now.Header.Get("ETag"))
	}
}

func verifyDPPElementReadBinding(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	db, err := sql.Open("pgx", policyProcessDSN(f, f.protected))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.Ex{"service_scope": "joint", "status": "active"}), &revision))
	element := "$['" + compoundSection + "']['Pressure']"
	path := elementDPPRoute + "/elements/" + strings.NewReplacer("%", "%25", "/", "%2F").Replace(element)
	request := map[string]any{"scope": "joint", "method": "GET", "path": path, "identifier": elementDPPID, "elementPath": element, "dppRepresentation": "compressed", "dppRevision": revision, "claims": map[string]string{"sub": "hiddenValue", "iss": issuer}, "subjectKeys": []string{}}
	for _, tc := range []struct {
		field  string
		value  any
		reject string
	}{
		{"", "", ""}, {"scope", "other", "ENFORCEMENT-DPP-REQUEST"}, {"method", "PATCH", "ENFORCEMENT-DPP-REQUEST"}, {"path", elementDPPRoute, "ENFORCEMENT-DPP-REQUEST"},
		{"identifier", "unrelated", "ENFORCEMENT-DPP-REQUEST"}, {"elementPath", "$['other']['Pressure']", "ENFORCEMENT-DPP-REQUEST"}, {"dppRevision", revision + 1, "ENFORCEMENT-DPP-REVISION"}, {"dppRepresentation", "unsupported", "ENFORCEMENT-DPP-REPRESENTATION"},
	} {
		tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		req := maps.Clone(request)
		if tc.field != "" {
			req[tc.field] = tc.value
		}
		body, signature := signReadTestEnvelope(t, tx, key, req)
		var document []byte
		var validator string
		query, args, err := dialect.From(goqu.Func("basyx_enforcement.dpp_read_element", body, signature)).Select("document", "validator").Prepared(true).ToSQL()
		require.NoError(t, err)
		err = tx.QueryRowContext(t.Context(), query, args...).Scan(&document, &validator)
		if tc.reject != "" {
			require.ErrorContains(t, err, tc.reject)
		} else {
			require.NoError(t, err)
			require.JSONEq(t, "null", string(document))
			require.NotEmpty(t, validator)
		}
		require.NoError(t, tx.Rollback())
	}
	verifyNumericDPPBinding(t, db, key, issuer, revision)
	var writeRole, rawProperty bool
	require.NoError(t, readRow(t, f.db, dialect.Select(
		goqu.Func("has_function_privilege", f.old, "basyx_enforcement.dpp_read_element(text,text)", "EXECUTE"),
		goqu.Func("has_any_column_privilege", f.protected, "public.property_element", "SELECT"),
	), &writeRole, &rawProperty))
	require.False(t, writeRole)
	require.False(t, rawProperty)
}

func compareDPPRelationshipRead(t *testing.T, ref, guard, actor string, status int, token dppToken) {
	t.Helper()
	before := readDPPElementResponse(t, ref, elementPatchPath(), actor, "", token)
	now := readDPPElementResponse(t, guard, elementPatchPath(), actor, "", token)
	require.Equal(t, status, before.Status, string(before.Body))
	require.Equal(t, status, now.Status, string(now.Body))
	require.Equal(t, before.Header.Get("ETag"), now.Header.Get("ETag"))
	if status == http.StatusOK {
		require.NotEmpty(t, now.Header.Get("ETag"))
		require.Equal(t, before.Body, now.Body)
		again := readDPPElementResponse(t, guard, elementPatchPath(), actor, now.Header.Get("ETag"), token)
		require.Equal(t, http.StatusNotModified, again.Status, string(again.Body))
		require.Empty(t, again.Body)
		return
	}
	require.Equal(t, directDPPError(t, before.Body), directDPPError(t, now.Body))
	require.Empty(t, now.Header.Get("ETag"))
}

// The compressed endpoint permits the public number for either XSD type.
func verifyNumericDPPBinding(t *testing.T, db *sql.DB, key []byte, issuer string, revision int64) {
	t.Helper()
	var firstTag string
	for _, label := range []string{"Integer", "IntTwin"} {
		tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		element := "$['" + scalarSection + "']['" + label + "']"
		req := map[string]any{"scope": "joint", "method": "GET", "identifier": scalarDPPID, "path": scalarRoute + strings.NewReplacer("%", "%25", "/", "%2F").Replace(element),
			"elementPath": element, "dppRepresentation": "compressed", "dppRevision": revision, "claims": map[string]string{"sub": "scalarRead", "iss": issuer}, "subjectKeys": []string{}}
		body, sig := signReadTestEnvelope(t, tx, key, req)
		query, args, err := dialect.From(goqu.Func("basyx_enforcement.dpp_read_element", body, sig)).Select("document", "validator").Prepared(true).ToSQL()
		require.NoError(t, err)
		var raw, tag string
		require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&raw, &tag))
		require.Equal(t, "42", raw)
		require.NotEmpty(t, tag)
		if firstTag == "" {
			firstTag = tag
		}
		require.Equal(t, firstTag, tag)
		require.NoError(t, tx.Rollback())
	}
}

func verifyDPPElementStandby(t *testing.T, f *scopeFixture, scope *sql.DB, file, issuer string, key []byte, token dppToken) {
	t.Helper()
	if standbyAdminDSN == "" {
		t.Skip("physical standby required; the standard Compose fixture provides one")
	}
	const actor = "standbyElement"
	ids := elementMemberIdentity(t, f)
	ids.assign(t, scope, issuer, actor, "viewer", "shell", "metadata", "content")
	standby, err := url.Parse(standbyAdminDSN)
	require.NoError(t, err)
	standby.Path = f.url.Path
	waitForFixtureReplay(t, f.db, standby)
	admin := standbyDB(t, standby)
	reader := *standby
	reader.User = url.UserPassword(f.protected, "scope-integration")
	dir := t.TempDir()
	endpoint := startRestrictedDPPAt(t, f, dir, dppProcessEnvironment(t, dir, file, issuer, true), key, reader.String())
	get := func(tag string) testenv.HTTPResult {
		return readDPPElementResponse(t, endpoint, elementPatchPath(), actor, tag, token)
	}
	before := get("")
	require.Equal(t, 200, before.Status, string(before.Body))
	require.Equal(t, `"initial"`+"\n", string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	ctx := t.Context()
	replayControl(ctx, t, admin, "pg_wal_replay_pause")
	t.Cleanup(func() { replayControl(context.WithoutCancel(ctx), t, admin, "pg_wal_replay_resume") })
	require.Eventually(t, func() bool {
		var paused string
		return readRow(t, admin, dialect.Select(goqu.Func("pg_get_wal_replay_pause_state")), &paused) == nil && paused == "paused"
	}, 5*time.Second, 25*time.Millisecond)
	revoke, args, err := dialect.Delete("rebac_grant").Where(goqu.Ex{"object_key": "submodel:" + ids.content, "subject_name": actor, "relation": "viewer"}).Prepared(true).ToSQL()
	require.NoError(t, err)
	changed, err := scope.ExecContext(ctx, revoke, args...)
	require.NoError(t, err)
	count, err := changed.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	stale := get(tag)
	require.Equal(t, 503, stale.Status, string(stale.Body))
	require.Empty(t, stale.Header.Get("ETag"))
	replayControl(ctx, t, admin, "pg_wal_replay_resume")
	waitForFixtureReplay(t, f.db, standby)
	fresh := get(tag)
	require.Equal(t, 200, fresh.Status, string(fresh.Body))
	require.Empty(t, fresh.Body)
	narrowed := fresh.Header.Get("ETag")
	require.NotEmpty(t, narrowed)
	require.NotEqual(t, tag, narrowed)
	require.Equal(t, 304, get(narrowed).Status)
}
