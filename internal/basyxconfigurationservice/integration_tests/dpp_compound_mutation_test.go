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
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const selectedDPPID = "urn:pilot:qualified-existing-content"
const compoundSection = "urn:pilot:semantic:alpha"

const compoundPeerID = "urn:pilot:shell:shared-technical-member"

func seedSharedCompoundShell(t *testing.T, f *scopeFixture) {
	t.Helper()
	seedShellWithMember(t, f, compoundPeerID, compoundContentID(t, f))
}

func seedShellWithMember(t *testing.T, f *scopeFixture, shell, member string) {
	t.Helper()
	aas := startPolicyService(t, processBinary(t, "aasrepositoryservice"), []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String()})
	raw, err := json.Marshal(map[string]any{"id": shell, "idShort": "SharedContentAAS", "modelType": "AssetAdministrationShell",
		"assetInformation": map[string]string{"assetKind": "Instance"}, "submodels": []any{map[string]any{"type": "ModelReference", "keys": []any{map[string]string{"type": "Submodel", "value": member}}}}})
	require.NoError(t, err)
	res := testenv.DoHTTP(t, http.MethodPost, aas+"/shells", raw, nil)
	require.Equal(t, http.StatusCreated, res.Status, string(res.Body))
}

func requireCompoundPeer(t *testing.T, f *scopeFixture) {
	t.Helper()
	peer := dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(compoundPeerID))
	refs := dialect.From("aas_submodel_reference").Select("id").Where(goqu.C("aas_id").In(peer))
	var id string
	require.NoError(t, readRow(t, f.db, dialect.From("aas_submodel_reference_key").Select("value").Where(goqu.C("reference_id").In(refs)), &id))
	require.Equal(t, compoundContentID(t, f), id)
}

func compoundPath() string { return "/v1/dpps/" + selectedDPPID }

func compoundBody(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{compoundSection: fields})
	require.NoError(t, err)
	return raw
}

func compoundContentID(t *testing.T, f *scopeFixture) string {
	t.Helper()
	var id string
	q := dialect.From("submodel").Select("submodel_identifier").Where(
		goqu.Func("starts_with", goqu.C("submodel_identifier"), selectedDPPID+"/submodels/"),
		goqu.C("submodel_identifier").Neq(selectedDPPID+"/submodels/DppMetadata"))
	require.NoError(t, readRow(t, f.db, q, &id))
	return id
}

type compoundRevisions struct{ shell, metadata, content, sequence int64 }

func compoundState(t *testing.T, f *scopeFixture) compoundRevisions {
	t.Helper()
	var state compoundRevisions
	for _, row := range []struct {
		kind, id string
		dest     *int64
	}{
		{"aas", selectedDPPID, &state.shell},
		{"submodel", selectedDPPID + "/submodels/DppMetadata", &state.metadata},
		{"submodel", compoundContentID(t, f), &state.content},
	} {
		require.NoError(t, readRow(t, f.db, dialect.From("resource_revision").Select(goqu.COALESCE(goqu.MAX("revision"), -1)).Where(goqu.Ex{"kind": row.kind, "identifier": row.id}), row.dest))
	}
	require.NoError(t, readRow(t, f.db, dialect.From("basyx_resource_revision_seq").Select("last_value"), &state.sequence))
	return state
}

func getCompound(t *testing.T, base string, token dppToken) testenv.HTTPResult {
	t.Helper()
	response := testenv.DoHTTP(t, http.MethodGet, base+compoundPath(), nil, dppHeaders(token, "reviewer"))
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	return response
}

func assertCompoundDocument(t *testing.T, response testenv.HTTPResult, value string) {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(response.Body, &doc))
	require.Equal(t, selectedDPPID, doc["digitalProductPassportId"])
	require.Equal(t, "origin", doc["facilityId"])
	require.Equal(t, "operator-123", doc["economicOperatorId"])
	require.Equal(t, []any{compoundSection}, doc["contentSpecificationIds"])
	require.Equal(t, map[string]any{"Pressure": value, "Retained": "unchanged", "Zz": "last", "Aardvark": "first"}, doc[compoundSection])
}

type compoundChange struct {
	name, actor string
	fields      map[string]any
	tag         func(string) string
	status      int
	value       string
}

func compoundRelationships(t *testing.T, f *scopeFixture) map[string][]string {
	t.Helper()
	var schema string
	require.NoError(t, readRow(t, f.db, dialect.From(goqu.S("basyx_enforcement").Table("relationship_scope")).Select("schema_name").Where(goqu.C("scope_name").Eq("joint")), &schema))
	state := make(map[string][]string)
	for _, table := range []string{"rebac_grant", "rebac_invitation", "rebac_submodel_link", "rebac_derivation", "rebac_object_revision", "rebac_audit_event"} {
		q, args, err := dialect.From(goqu.S(schema).Table(table).As("r")).Select(goqu.Func("to_jsonb", goqu.I("r"))).Prepared(true).ToSQL()
		require.NoError(t, err)
		rows, err := f.db.QueryContext(t.Context(), q, args...)
		require.NoError(t, err)
		for rows.Next() {
			var data string
			require.NoError(t, rows.Scan(&data))
			state[table] = append(state[table], data)
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		slices.Sort(state[table])
	}
	return state
}

func verifySelectedCompound(t *testing.T, legacy, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	before := getCompound(t, legacy.url, token)
	actual := getCompound(t, guarded.url, token)
	require.Equal(t, string(before.Body), string(actual.Body))
	require.Equal(t, before.Header.Get("ETag"), actual.Header.Get("ETag"))
	relationships := compoundRelationships(t, guarded.f)
	checks := []compoundChange{
		{"read_only_denied", "reviewer", map[string]any{"Pressure": "denied"}, passTag, 403, "initial"},
		{"stale", "updateOnly", map[string]any{"Pressure": "stale"}, fixedCondition(`"stale"`), 412, "initial"},
		{"read_filtered_writer", "restricted", map[string]any{"Pressure": "approved"}, passTag, 200, "approved"},
		{"unchanged_member", "updateOnly", map[string]any{"Pressure": "approved"}, passTag, 200, "approved"},
		{"empty_section", "updateOnly", map[string]any{}, passTag, 200, "approved"},
		{"unicode_escapes", "updateOnly", map[string]any{"Pressure": "é/温度 <&>\nreading"}, passTag, 200, "é/温度 <&>\nreading"},
		{"unconditional", "updateOnly", map[string]any{"Pressure": "plain"}, nil, 200, "plain"},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			want := compoundChangeThroughHTTP(t, legacy, token, tc)
			got := compoundChangeThroughHTTP(t, guarded, token, tc)
			require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
			require.Equal(t, compoundState(t, legacy.f), compoundState(t, guarded.f))
			requireCompoundPeer(t, legacy.f)
			requireCompoundPeer(t, guarded.f)
		})
	}
	for _, tc := range []compoundChange{
		{"missing_unconditional_no_change", "updateOnly", map[string]any{"Pressure": "plain"}, nil, 200, "plain"},
		{"missing_condition_and_both_change", "updateOnly", map[string]any{"Pressure": "with-history-gap"}, passTag, 200, "with-history-gap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, e := range []sequenceEndpoint{legacy, guarded} {
				targets := goqu.Or(goqu.Ex{"kind": "aas", "identifier": selectedDPPID},
					goqu.Ex{"kind": "submodel", "identifier": []string{compoundContentID(t, e.f), selectedDPPID + "/submodels/DppMetadata"}})
				query, args, err := dialect.Delete("resource_revision").Where(targets).Prepared(true).ToSQL()
				require.NoError(t, err)
				_, err = e.f.db.ExecContext(t.Context(), query, args...)
				require.NoError(t, err)
			}
			want := compoundChangeThroughHTTP(t, legacy, token, tc)
			got := compoundChangeThroughHTTP(t, guarded, token, tc)
			require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
			require.Equal(t, compoundState(t, legacy.f), compoundState(t, guarded.f))
		})
	}
	for _, e := range []sequenceEndpoint{legacy, guarded} {
		got := testenv.DoHTTP(t, http.MethodPatch, e.url+"/v1/dpps/urn:pilot:missing-content", compoundBody(t, map[string]any{"Pressure": "unused"}), dppHeaders(token, "updateOnly"))
		require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
	}
	require.Equal(t, relationships, compoundRelationships(t, guarded.f))
	unchanged := compoundState(t, guarded.f)
	for _, fields := range []map[string]any{{"NewField": "other"}, {"Pressure": nil}, {"Pressure": 3}, {"Pressure": map[string]string{"Lower": "nested"}}} {
		got := testenv.DoHTTP(t, http.MethodPatch, guarded.url+compoundPath(), compoundBody(t, fields), dppHeaders(token, "updateOnly"))
		require.Equal(t, http.StatusServiceUnavailable, got.Status, string(got.Body))
		require.Equal(t, unchanged, compoundState(t, guarded.f))
	}
}

func compoundChangeThroughHTTP(t *testing.T, e sequenceEndpoint, token dppToken, tc compoundChange) testenv.HTTPResult {
	t.Helper()
	initial := getCompound(t, e.url, token)
	prior := compoundState(t, e.f)
	headers := dppHeaders(token, tc.actor)
	if tc.tag != nil {
		headers["If-Match"] = tc.tag(initial.Header.Get("ETag"))
	}
	got := testenv.DoHTTP(t, http.MethodPatch, e.url+compoundPath(), compoundBody(t, tc.fields), headers)
	require.Equal(t, tc.status, got.Status, string(got.Body))
	full := getCompound(t, e.url, token)
	assertCompoundDocument(t, full, tc.value)
	if tc.status != http.StatusOK {
		require.Equal(t, prior, compoundState(t, e.f))
		require.JSONEq(t, string(initial.Body), string(full.Body))
		return got
	}
	require.JSONEq(t, string(full.Body), string(got.Body))
	after := compoundState(t, e.f)
	if prior.shell >= 0 || tc.tag == nil {
		require.Equal(t, prior.shell, after.shell)
	} else {
		require.Zero(t, after.shell)
	}
	require.Greater(t, after.metadata, prior.metadata)
	return got
}

func verifyCompoundNativeLock(t *testing.T, f *scopeFixture, guarded, native string, token dppToken) {
	t.Helper()
	barrier := holdDPPPropertyUpdate(t, f)
	headers := dppHeaders(token, "updateOnly")
	headers["If-Match"] = getCompound(t, guarded, token).Header.Get("ETag")
	held := dppChangeAsync(t, guarded+compoundPath(), string(compoundBody(t, map[string]any{"Pressure": "test-hold-dpp-write"})), headers)
	waitForDPPDatabaseBlock(t, f, f.old, held)
	endpoint := native + "/submodels/" + common.EncodeString(compoundContentID(t, f)) + "/submodel-elements/Pressure/$value"
	other := dppChangeAsync(t, endpoint, `"next-native-value"`, dppHeaders(token, "nativeEditor"))
	waitForDPPDatabaseBlock(t, f, f.beta, other)
	require.NoError(t, barrier.Commit())
	committed := <-held
	require.Equal(t, 200, committed.Status, string(committed.Body))
	assertCompoundDocument(t, committed, "test-hold-dpp-write")
	next := <-other
	require.Equal(t, 204, next.Status, string(next.Body))
	assertCompoundDocument(t, getCompound(t, guarded, token), "next-native-value")
}

func verifyCompoundRollback(t *testing.T, f *scopeFixture, base string, token dppToken) {
	t.Helper()
	before := getCompound(t, base, token)
	prior := compoundState(t, f)
	headers := dppHeaders(token, "updateOnly")
	headers["If-Match"] = before.Header.Get("ETag")
	body := compoundBody(t, map[string]any{"Pressure": "test-incompatible-projection", "Retained": "must-roll-back"})
	res := testenv.DoHTTP(t, http.MethodPatch, base+compoundPath(), body, headers)
	require.Equal(t, http.StatusServiceUnavailable, res.Status, string(res.Body))
	after := getCompound(t, base, token)
	require.Equal(t, before.Body, after.Body)
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	require.Equal(t, prior, compoundState(t, f))
}

func verifyCompoundConditionalRace(t *testing.T, first, second string, token dppToken) {
	t.Helper()
	headers := dppHeaders(token, "updateOnly")
	headers["If-Match"] = getCompound(t, first, token).Header.Get("ETag")
	requests := []dppConditionalRequest{
		{first + compoundPath(), compoundBody(t, map[string]any{"Pressure": "first"})},
		{second + compoundPath(), compoundBody(t, map[string]any{"Pressure": "second"})},
	}
	successful := raceDPPConditionalWrites(t, requests, headers)
	full := getCompound(t, first, token)
	require.JSONEq(t, string(full.Body), string(successful.Body))
	require.Contains(t, full.Header.Get("ETag"), strings.Trim(successful.Header.Get("ETag"), `"`))
}

type dppConditionalRequest struct {
	url  string
	body []byte
}

func raceDPPConditionalWrites(t *testing.T, requests []dppConditionalRequest, headers map[string]string) testenv.HTTPResult {
	t.Helper()
	start := make(chan struct{})
	done := make(chan testenv.HTTPResult, len(requests))
	for _, req := range requests {
		go func() { <-start; done <- testenv.DoHTTP(t, http.MethodPatch, req.url, req.body, headers) }()
	}
	close(start)
	var successful testenv.HTTPResult
	var statuses []int
	for range requests {
		result := <-done
		statuses = append(statuses, result.Status)
		if result.Status == http.StatusOK {
			successful = result
		}
	}
	require.ElementsMatch(t, []int{200, 412}, statuses)
	return successful
}
