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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const createDPPID = "urn:pilot:ordinary-compressed-create"

func createDPPDocument(t *testing.T, id string) []byte {
	t.Helper()
	doc := map[string]any{"digitalProductPassportId": id, "uniqueProductIdentifier": "urn:product:a", "granularity": "Batch", "dppSchemaVersion": "1.0.0", "dppStatus": "active", "lastUpdate": "2026-07-02T03:04:05.123456789+05:45", "economicOperatorId": "literal-é", "facilityId": "visible to reviewer", "contentSpecificationIds": []string{compoundSection}, compoundSection: map[string]string{"Blank": "", "Unicode": "膏", "Retained": "ordered"}}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

func assertCreateResponses(t *testing.T, want, got testenv.HTTPResult, status int) {
	t.Helper()
	require.Equal(t, status, want.Status, string(want.Body))
	require.Equal(t, want.Status, got.Status, string(got.Body))
	require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
	if status >= 400 {
		require.Equal(t, directDPPError(t, want.Body), directDPPError(t, got.Body))
		return
	}
	require.JSONEq(t, string(want.Body), string(got.Body))
}

func compareCreateRequests(t *testing.T, reference, guarded sequenceEndpoint, token dppToken, actor string, body []byte, condition map[string]string, status int) {
	t.Helper()
	headers := dppHeaders(token, actor)
	for k, v := range condition {
		headers[k] = v
	}
	want := testenv.DoHTTP(t, http.MethodPost, reference.url+"/v1/dpps", body, headers)
	got := testenv.DoHTTP(t, http.MethodPost, guarded.url+"/v1/dpps", body, headers)
	assertCreateResponses(t, want, got, status)
}

func verifyCompressedCreate(t *testing.T, reference, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	raw := createDPPDocument(t, createDPPID)
	scopedBefore := compoundRelationships(t, guarded.f)
	compareCreateRequests(t, reference, guarded, token, "reviewer", raw, nil, 403)
	compareCreateRequests(t, reference, guarded, token, "creator", []byte(`{"dppStatus":"unknown"}`), nil, 400)
	compareCreateRequests(t, reference, guarded, token, "creator", raw, map[string]string{"If-Match": `"stale"`}, 412)
	compareCreateRequests(t, reference, guarded, token, "creator", raw, map[string]string{"If-None-Match": "*"}, 412)
	compareCreateRequests(t, reference, guarded, token, "creator", raw, nil, 201)
	compareCreateRequests(t, reference, guarded, token, "creator", raw, nil, 409)
	path := "/v1/dpps/" + createDPPID
	headers := dppHeaders(token, "reviewer")
	expected := testenv.DoHTTP(t, http.MethodGet, reference.url+path, nil, headers)
	current := testenv.DoHTTP(t, http.MethodGet, guarded.url+path, nil, headers)
	assertCreateResponses(t, expected, current, 200)
	require.Equal(t, createdPassportGraph(t, reference.f), createdPassportGraph(t, guarded.f))
	checkCreatedPolicyOwners(t, guarded.f)
	var invalid map[string]any
	require.NoError(t, json.Unmarshal(raw, &invalid))
	invalid[compoundSection] = map[string]any{"Invalid key": "unchanged"}
	bad, err := json.Marshal(invalid)
	require.NoError(t, err)
	compareCreateRequests(t, reference, guarded, token, "creator", bad, nil, 409)
	invalid["digitalProductPassportId"] = createDPPID + "-fresh-invalid"
	bad, err = json.Marshal(invalid)
	require.NoError(t, err)
	compareCreateRequests(t, reference, guarded, token, "creator", bad, nil, 400)
	verifyOptionalFacilityCreate(t, reference, guarded, token)
	verifyMemberCollisionRollback(t, reference, guarded, token)
	require.Equal(t, scopedBefore, compoundRelationships(t, guarded.f))
}

func verifyOptionalFacilityCreate(t *testing.T, reference, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	id := createDPPID + "-seven-headers"
	var document map[string]any
	require.NoError(t, json.Unmarshal(createDPPDocument(t, id), &document))
	delete(document, "facilityId")
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	compareCreateRequests(t, reference, guarded, token, "creator", raw, nil, 201)
	headers := dppHeaders(token, "reviewer")
	path := "/v1/dpps/" + id
	want := testenv.DoHTTP(t, http.MethodGet, reference.url+path, nil, headers)
	got := testenv.DoHTTP(t, http.MethodGet, guarded.url+path, nil, headers)
	assertCreateResponses(t, want, got, 200)
	require.NotContains(t, string(got.Body), `"facilityId"`)
}

func createdPassportGraph(t *testing.T, f *scopeFixture) map[string][]string {
	t.Helper()
	instant := dialect.From("aas").Select("db_created_at").Where(goqu.C("aas_id").Eq(createDPPID))
	elements := dialect.From("submodel_element").Select("id").Where(goqu.C("db_created_at").Eq(instant))
	supplemental := "submodel_element_supplemental_semantic_id_reference"
	refs := dialect.From(supplemental).Select("id").Where(goqu.C("submodel_element_id").In(elements))
	graph := map[string][]string{}
	for _, table := range []string{"aas", "aas_payload", "asset_information", "aas_submodel_reference", "aas_submodel_reference_key", "aas_submodel_reference_payload", "submodel", "submodel_payload", "submodel_semantic_id_reference", "submodel_semantic_id_reference_key", "submodel_semantic_id_reference_payload", "submodel_element", "submodel_element_payload", "submodel_element_list", "property_element", "property_element_payload", "submodel_element_semantic_id_reference", "submodel_element_semantic_id_reference_key", "submodel_element_semantic_id_reference_payload", "submodel_element_supplemental_semantic_id_reference", "submodel_element_supplemental_semantic_id_reference_key", "submodel_element_supplemental_semantic_id_reference_payload"} {
		data := goqu.L("? - 'db_created_at' - 'db_updated_at' - 'auth_uuid' - 'policy_submodel_id'", goqu.Func("to_jsonb", goqu.I("r")))
		if table == "aas_submodel_reference_key" {
			data = goqu.L("? - 'policy_aas_id'", data)
		}
		rowsForCreate := goqu.I("r.db_created_at").Eq(instant)
		switch table {
		case supplemental:
			rowsForCreate = goqu.I("r.submodel_element_id").In(elements)
		case supplemental + "_key", supplemental + "_payload":
			rowsForCreate = goqu.I("r.reference_id").In(refs)
		}
		q, a, err := dialect.From(goqu.T(table).As("r")).Select(data).Where(rowsForCreate).Prepared(true).ToSQL()
		require.NoError(t, err)
		rows, err := f.db.QueryContext(t.Context(), q, a...)
		require.NoError(t, err)
		for rows.Next() {
			var record string
			require.NoError(t, rows.Scan(&record))
			graph[table] = append(graph[table], record)
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
		slices.Sort(graph[table])
	}
	return graph
}

func checkCreatedPolicyOwners(t *testing.T, f *scopeFixture) {
	t.Helper()
	keys := goqu.T("aas_submodel_reference_key").As("k")
	parents := goqu.T("aas_submodel_reference").As("r")
	q := dialect.From(keys).Join(parents, goqu.On(goqu.I("k.reference_id").Eq(goqu.I("r.id")))).
		Where(goqu.L("? IS DISTINCT FROM ?", goqu.I("k.policy_aas_id"), goqu.I("r.aas_id"))).Select(goqu.COUNT("*"))
	var wrongShellOwners int
	require.NoError(t, readRow(t, f.db, q, &wrongShellOwners))
	require.Zero(t, wrongShellOwners)

	for table, fk := range map[string]string{"property_element": "id", "submodel_element_semantic_id_reference_key": "reference_id"} {
		var mismatches int
		q := dialect.From(goqu.T(table).As("data")).Join(goqu.T("submodel_element").As("e"), goqu.On(goqu.I("data."+fk).Eq(goqu.I("e.id")))).Where(goqu.L("? IS DISTINCT FROM ?", goqu.I("data.policy_submodel_id"), goqu.I("e.submodel_id"))).Select(goqu.COUNT("*"))
		require.NoError(t, readRow(t, f.db, q, &mismatches))
		require.Zero(t, mismatches)
	}
}

func verifyMemberCollisionRollback(t *testing.T, reference, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	id := "urn:pilot:rollback-existing-metadata"
	member := id + "/submodels/Alpha-300a3b7c4fe0b204"
	for _, e := range []sequenceEndpoint{reference, guarded} {
		q, a, err := dialect.Insert("submodel").Rows(goqu.Record{"submodel_identifier": member, "id_short": "Original"}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = e.f.db.ExecContext(t.Context(), q, a...)
		require.NoError(t, err)
	}
	compareCreateRequests(t, reference, guarded, token, "creator", createDPPDocument(t, id), nil, 409)
	for _, e := range []sequenceEndpoint{reference, guarded} {
		var shells, members, revs int
		require.NoError(t, readRow(t, e.f.db, dialect.From("aas").Select(goqu.COUNT("*")).Where(goqu.C("aas_id").Eq(id)), &shells))
		require.Zero(t, shells)
		require.NoError(t, readRow(t, e.f.db, dialect.From("submodel").Select(goqu.COUNT("*")).Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), id+"/submodels/")), &members))
		require.Equal(t, 1, members)
		require.NoError(t, readRow(t, e.f.db, dialect.From("resource_revision").Select(goqu.COUNT("*")).Where(goqu.Func("starts_with", goqu.C("identifier"), id)), &revs))
		require.Zero(t, revs)
	}
}

func verifyDPPCreateBinding(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	id := "urn:pilot:uncommitted-create"
	raw := createDPPDocument(t, id)
	hash := sha256.Sum256(raw)
	db, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.Ex{"status": "active", "service_scope": "joint"}), &revision))
	for _, role := range []string{f.reader, f.protected, f.old} {
		var ok bool
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement.create_dpp(text)", "EXECUTE")), &ok))
		require.Equal(t, role == f.old, ok)
	}
	for _, tc := range []struct {
		field string
		value any
		code  string
	}{{"identifier", id + "-other", "CREATEHEADER"}, {"dppCreateValidation", "missing", "WRITEREQUEST"}, {"mutationHash", "other", "WRITEREQUEST"}, {"method", "PATCH", "WRITEREQUEST"}, {"path", "/v1/dpps/ignored", "WRITEREQUEST"}, {"dppRevision", revision + 1, "REVISION"}, {"scope", "other", "WRITEREQUEST"}, {"claims", map[string]string{"iss": issuer, "sub": "reviewer"}, "DENIED"}} {
		t.Run("create_"+tc.field, func(t *testing.T) {
			tx, e := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			require.NoError(t, e)
			defer func() { _ = tx.Rollback() }()
			req := map[string]any{"method": "POST", "scope": "joint", "path": "/v1/dpps", "identifier": id, "dppRepresentation": "compressed", "dppCreateValidation": "complete", "dppRevision": revision, "mutationHash": hex.EncodeToString(hash[:]), "subjectKeys": []string{}, "claims": map[string]string{"iss": issuer, "sub": "creator"}}
			req[tc.field] = tc.value
			bindReadTestEnvelope(t, tx, key, req)
			q, a, e := dialect.Select(goqu.Func("basyx_enforcement.create_dpp", string(raw))).Prepared(true).ToSQL()
			require.NoError(t, e)
			var got string
			require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, a...).Scan(&got), "ENFORCEMENT-DPP-"+tc.code)
		})
	}
}

func verifyDPPCreateAtomicRace(t *testing.T, first, second string, token dppToken) {
	t.Helper()
	id := "urn:pilot:concurrent-compressed-create"
	payload := createDPPDocument(t, id)
	start := make(chan struct{})
	responses := make(chan testenv.HTTPResult, 2)
	headers := dppHeaders(token, "creator")
	for _, base := range []string{first, second} {
		go func() { <-start; responses <- testenv.DoHTTP(t, http.MethodPost, base+"/v1/dpps", payload, headers) }()
	}
	close(start)
	a, b := <-responses, <-responses
	require.ElementsMatch(t, []int{201, 409}, []int{a.Status, b.Status})
	if a.Status != 201 {
		a, b = b, a
	}
	require.NotEmpty(t, a.Header.Get("ETag"))
	require.Empty(t, b.Header.Get("ETag"))
	got := testenv.DoHTTP(t, http.MethodGet, first+"/v1/dpps/"+id, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, 200, got.Status)
	require.Contains(t, got.Header.Get("ETag"), strings.Trim(a.Header.Get("ETag"), `"`))
	var body map[string]any
	require.NoError(t, json.Unmarshal(got.Body, &body))
	require.Equal(t, id, body["digitalProductPassportId"])
}
