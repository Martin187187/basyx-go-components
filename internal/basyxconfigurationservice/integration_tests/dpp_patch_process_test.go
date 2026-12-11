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
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const facilityTestID = "urn:pilot:write-existing-facility"

func facilityPolicy(t *testing.T) string {
	t.Helper()
	const route = "/v1/dpps/*"
	rules := []map[string]any{elementReadTestRule("reviewer", route), elementReadTestRule("restricted", route, "$sme.economicOperatorId#value")}
	for _, actor := range []string{"restricted", "updateOnly"} {
		update := elementReadTestRule(actor, route)
		update["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		rules = append(rules, update)
	}
	deleteRule := elementReadTestRule("passportEraser", route, "$sme.facilityId#value")
	deleteRule["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	rules = append(rules, deleteRule)
	creator := elementReadTestRule("creator", "/v1/dpps")
	creator["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	rules = append(rules, creator)

	native := elementReadTestRule("nativeEditor", "/submodels/*/submodel-elements/*/$value")
	native["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	rules = append(rules, native)
	for _, rights := range [][]string{{"UPDATE"}, {"UPDATE", "READ"}} {
		restricted := elementReadTestRule("restricted", "/v1/dpps/urn:pilot:unqualified-update", "$sme.economicOperatorId#value")
		restricted["ACL"].(map[string]any)["RIGHTS"] = rights
		rules = append(rules, restricted)
	}
	for _, item := range facilityResponseRules() {
		rule := elementReadTestRule(item.actor, "/v1/dpps/urn:pilot:mixed-visibility", "$sme.facilityId#value")
		rule["ACL"].(map[string]any)["RIGHTS"] = item.rights
		rule["FILTER"].(map[string]any)["CONDITION"] = map[string]bool{"$boolean": item.allow}
		rules = append(rules, rule)
		if item.overlap {
			open := elementReadTestRule(item.actor, "/v1/dpps/urn:pilot:mixed-visibility")
			open["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
			rules = append(rules, open)
		}
	}
	rules = append(rules, elementPatchTestRules()...)
	rules = append(rules, elementLookupTestRules()...)
	rules = append(rules, scalarElementReadRules(t)...)
	b, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return string(b)
}

func TestDPPFacilityPatchThroughRestrictedService(t *testing.T) {
	// This test uses the physical standby shared by all fixture databases.
	f, reference := newFixture(t), newFixture(t)
	bin := processBinary(t, "dppapiservice")
	for _, fixture := range []*scopeFixture{f, reference} {
		t.Run("create_via_ordinary_route", func(t *testing.T) {
			seed := startPolicyService(t, bin, []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + fixture.url.String()})
			seedDPPWithHeader(t, seed, facilityTestID, "product-99", map[string]any{"facilityId": "original"})
			seedSinglePassport(t, seed, "urn:pilot:compound-write", "product-100", true)
			seedDPPWithHeader(t, seed, selectedDPPID, "product-103", map[string]any{
				"facilityId": "origin", "contentSpecificationIds": []string{compoundSection},
				compoundSection: map[string]string{"Pressure": "initial", "Retained": "unchanged", "Zz": "last", "Aardvark": "first"},
			})
			seedDPPWithHeader(t, seed, elementDPPID, "product-element", map[string]any{
				"facilityId": "origin", "contentSpecificationIds": []string{compoundSection},
				compoundSection: map[string]string{"Pressure": "initial", "Retained": "unchanged"},
			})
			seedDPPScalarElements(t, seed, fixture)
			decorateElementOverHTTP(t, fixture)
			seedFuturePassports(t, seed)
			seedSharedCompoundShell(t, fixture)
			seedDPPWithHeader(t, seed, "urn:pilot:mixed-visibility", "product-102", map[string]any{"facilityId": "original"})
			seedDPPWithHeader(t, seed, "urn:pilot:unqualified-update", "product-101", map[string]any{"facilityId": "original"})
		})
	}
	dir := t.TempDir()
	file := privateFile(t, dir, "rules.json", []byte(facilityPolicy(t)))
	issuer, token := recorderTestIdentity(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolate_create_writer"))
	keys := f.installReadKeys(t, f.protected, f.old, f.beta)
	readerKey, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	scopes := []scope{{Name: "joint", Logins: []string{f.alpha}, Controllers: []string{f.reader}, DPPReaders: []string{f.protected}, DPPWriters: []string{f.old}, ProtectedWriters: []string{f.beta}, DPPPolicyFile: file, StartupPublisher: f.alpha}}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	env := dppProcessEnvironment(t, dir, file, issuer, false)
	ref := startPolicyService(t, bin, slices.Concat(env, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + reference.url.String()}))
	env = append(env, "RLS_PV_DPP_WRITER_DSN="+policyProcessDSN(f, f.old), "RLS_PV_DPP_WRITER_BINDING_KEY_FILE="+privateFile(t, dir, "writer.key", []byte(keys[f.old])))
	guarded := startRestrictedDPPAt(t, f, dir, env, readerKey, policyProcessDSN(f, f.protected))
	t.Run("element_read", func(t *testing.T) {
		verifyDPPElementReads(t, ref, guarded, token)
		verifyDPPScalarElements(t, ref, guarded, token)
		verifyDPPElementReadBinding(t, f, readerKey, issuer)
	})
	t.Run("compressed_collection_create", func(t *testing.T) {
		verifyCompressedCreate(t, sequenceEndpoint{reference, ref}, sequenceEndpoint{f, guarded}, token)
	})
	t.Run("metadata_only_create", func(t *testing.T) {
		verifyMetadataOnlyCreates(t, sequenceEndpoint{reference, ref}, sequenceEndpoint{f, guarded}, token, "creator")
	})
	t.Run("future_stored_clock", func(t *testing.T) {
		verifyFuturePassports(t, sequenceEndpoint{reference, ref}, sequenceEndpoint{f, guarded}, token)
	})
	target := "/v1/dpps/" + url.PathEscape(facilityTestID)
	t.Run("successor_sequence", func(t *testing.T) {
		verifyDPPSuccessorSequence(t, sequenceEndpoint{reference, ref + target}, sequenceEndpoint{f, guarded + target}, token)
	})
	t.Run("required_write_condition", func(t *testing.T) {
		cfg := slices.Concat(env, []string{"SERVER_CONDITIONALREQUESTS_REQUIREIFMATCH=true"})
		legacyRequired := startPolicyService(t, bin, slices.Concat(cfg, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + reference.url.String()}))
		guardedRequired := startRestrictedDPPAt(t, f, t.TempDir(), cfg, readerKey, policyProcessDSN(f, f.protected))
		for _, service := range []sequenceEndpoint{{reference, legacyRequired + target}, {f, guardedRequired + target}} {
			service.change(t, sequenceInput{name: "required", status: 428}, token)
			service.change(t, sequenceInput{name: "none wildcard", header: "If-None-Match", value: fixedCondition("*"), status: 412}, token)
		}
	})
	for _, base := range []string{ref, guarded} {
		t.Run("conditional_patch", func(t *testing.T) { verifyDPPFacilityChanges(t, base+target, token) })
	}
	headers := map[string]string{"Authorization": "Bearer " + token("restricted", "passport", time.Now().Add(time.Hour))}
	for _, row := range []struct {
		path, body string
		status     int
	}{{"/v1/dpps/urn:pilot:unqualified-update", `{"facilityId":"unqualified"}`, 503}, {target, `{"facilityId":null}`, 503}, {target, `{"uniqueProductIdentifier":"new"}`, 503}, {target, `{"facilityId":42}`, 400}, {target + "?representation=full", `{"facilityId":"x"}`, 501}, {"/v1/dpps/urn:pilot:compound-write", `{"facilityId":"x"}`, 503}} {
		got := testenv.DoHTTP(t, http.MethodPatch, guarded+row.path, []byte(row.body), headers)
		require.Equal(t, row.status, got.Status, string(got.Body))
	}
	verifyDPPUpdateResponseMasks(t, ref, guarded, token)
	t.Run("selected_element", func(t *testing.T) {
		verifySelectedElementPatch(t, sequenceEndpoint{reference, ref}, sequenceEndpoint{f, guarded}, token)
	})
	t.Run("selected_compound", func(t *testing.T) {
		verifySelectedCompound(t, sequenceEndpoint{reference, ref}, sequenceEndpoint{f, guarded}, token)
	})
	peer := startRestrictedDPPAt(t, f, t.TempDir(), env, readerKey, policyProcessDSN(f, f.protected))
	t.Run("one_conditional_element_writer", func(t *testing.T) { verifyElementConditionalRace(t, guarded, peer, token) })
	t.Run("same_id_create_on_two_processes", func(t *testing.T) { verifyDPPCreateAtomicRace(t, guarded, peer, token) })
	verifyDPPFacilityConcurrentCondition(t, guarded+target, peer+target, token)
	t.Run("same_compound_validator", func(t *testing.T) { verifyCompoundConditionalRace(t, guarded, peer, token) })
	native := startPolicyService(t, processBinary(t, "submodelrepositoryservice"), slices.Concat(env, []string{"RLS_PV_ENABLED=true", "ABAC_POLICY_FILE_IMPORT=never", "POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_WRITER_DSN=" + policyProcessDSN(f, f.beta), "RLS_PV_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "native.key", []byte(keys[f.beta]))}))
	verifyDPPNativeDependencyLocks(t, f, guarded+target, native, token)
	t.Run("compound_native_overlap", func(t *testing.T) { verifyCompoundNativeLock(t, f, guarded, native, token) })
	verifyDPPConcurrentNativePrestate(t, f, peer+target, token)
	verifyDPPAbsentRevisions(t, f, guarded+target, token)
	verifyDPPFacilityACLs(t, f)
	verifyDPPWritePool(t, f)
	writerKey, err := hex.DecodeString(keys[f.old])
	require.NoError(t, err)
	verifyDPPFacilityBinding(t, f, writerKey, issuer)
	t.Run("signed_service_clock", func(t *testing.T) { verifyDPPSignedServiceTime(t, f) })
	verifyDPPCreateBinding(t, f, writerKey, issuer)
	t.Run("required_foreign_key", func(t *testing.T) { verifyDPPForeignKeyReadiness(t, f, guarded+target, token) })
	verifyDPPFacilityRollsBack(t, f, guarded+target, token)
	t.Run("compound_poststate_rollback", func(t *testing.T) { verifyCompoundRollback(t, f, guarded, token) })
}

func verifyDPPFacilityChanges(t *testing.T, endpoint string, token func(string, string, time.Time) string) {
	t.Helper()
	headers := func(sub string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + token(sub, "passport", time.Now().Add(time.Hour))}
	}
	read := func(sub string) testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, endpoint, nil, headers(sub))
	}
	first := read("restricted")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	require.NotContains(t, string(first.Body), "operator-123")
	require.Equal(t, 403, read("updateOnly").Status)
	reviewer := read("reviewer")
	require.Equal(t, http.StatusOK, reviewer.Status, string(reviewer.Body))
	initial := reviewer.Header.Get("ETag")
	require.NotEmpty(t, initial)
	for _, actor := range []string{"restricted", "updateOnly"} {
		conditions := headers(actor)
		conditions["If-Match"] = reviewer.Header.Get("ETag")
		response := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"`+actor+`"}`), conditions)
		require.Equal(t, 200, response.Status, string(response.Body))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(response.Body, &doc))
		require.Equal(t, actor, doc["facilityId"])
		require.Equal(t, "operator-123", doc["economicOperatorId"])
		reviewer = read("reviewer")
		require.Equal(t, 200, reviewer.Status, string(reviewer.Body))
		require.JSONEq(t, string(response.Body), string(reviewer.Body))
		require.Regexp(t, `^"[0-9]+-[0-9a-f]{16}"$`, response.Header.Get("ETag"))
		require.Contains(t, reviewer.Header.Get("ETag"), strings.Trim(response.Header.Get("ETag"), `"`))
		require.NotContains(t, string(read("restricted").Body), "operator-123")
	}
	before := reviewer
	stale := headers("updateOnly")
	stale["If-Match"] = initial
	for _, check := range []struct {
		head   map[string]string
		status int
	}{{stale, 412}, {headers("reviewer"), 403}, {headers("outsider"), 403}} {
		got := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"denied"}`), check.head)
		require.Equal(t, check.status, got.Status, string(got.Body))
		reviewer = read("reviewer")
		require.Equal(t, string(before.Body), string(reviewer.Body))
		require.Equal(t, before.Header.Get("ETag"), reviewer.Header.Get("ETag"))
	}
}

func verifyDPPFacilityACLs(t *testing.T, f *scopeFixture) {
	t.Helper()
	scopeDB, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	defer func() { _ = scopeDB.Close() }()
	var raw, reader, writer bool
	q := dialect.Select(goqu.Func("has_table_privilege", f.old, "public.property_element", "SELECT,UPDATE,DELETE"), goqu.Func("has_function_privilege", f.old, "basyx_enforcement.dpp_by_id(text,text)", "EXECUTE"), goqu.Func("has_function_privilege", f.old, "basyx_enforcement.dpp_patch_facility(text)", "EXECUTE"))
	require.NoError(t, readRow(t, scopeDB, q, &raw, &reader, &writer))
	require.False(t, raw)
	require.False(t, reader)
	require.True(t, writer)
	receiptACL := dialect.Select(goqu.Func("has_table_privilege", f.old, "basyx_enforcement.dpp_patch_response_receipt", "SELECT,INSERT,UPDATE,DELETE"))
	require.NoError(t, readRow(t, scopeDB, receiptACL, &raw))
	require.False(t, raw)
	for _, op := range []string{
		"issue_dpp_patch_response(jsonb,bigint,bigint,bigint)",
		"dpp_compound_response_members(text,uuid,uuid,uuid)",
		"project_dpp_element_patch_response(jsonb,bigint,uuid,text[],bigint,bigint,text,text)",
	} {
		privilege := dialect.Select(goqu.Func("has_function_privilege", f.old, "basyx_enforcement."+op, "EXECUTE"))
		require.NoError(t, readRow(t, f.db, privilege, &raw))
		require.False(t, raw, op)
	}
	for _, role := range []string{f.reader, f.protected, f.old} {
		for _, op := range []string{"dpp_patch_response(text,uuid)", "dpp_patch_existing_content(text)", "dpp_patch_element(text)", "dpp_element_update_admission()", "delete_dpp()", "dpp_delete_admission()"} {
			var canPatch bool
			privilege := dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement."+op, "EXECUTE"))
			require.NoError(t, readRow(t, f.db, privilege, &canPatch))
			require.Equal(t, role == f.old, canPatch)
		}
	}
	operation := dialect.From(goqu.Func("basyx_enforcement.dpp_patch_facility", `{"facilityId":"change"}`)).Select("document")
	var doc []byte
	require.ErrorContains(t, readRow(t, scopeDB, operation, &doc), "ENFORCEMENT-DPP-WRITEREQUEST")
}

func verifyDPPFacilityBinding(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	db, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.Ex{"service_scope": "joint", "status": "active"}), &revision))
	verifyDPPDeleteBinding(t, db, revision, key, issuer)
	for _, operation := range []struct{ routine, id, raw string }{
		{"dpp_patch_facility", facilityTestID, `{"facilityId":"bound"}`},
		{"dpp_patch_existing_content", selectedDPPID, string(compoundBody(t, map[string]any{"Pressure": "bound"}))},
		{"dpp_patch_element", elementDPPID, `"bound"`},
	} {
		t.Run(operation.routine, func(t *testing.T) {
			checkDPPMutationBinding(t, db, key, issuer, revision, operation.routine, operation.id, operation.raw)
		})
	}
}

func checkDPPMutationBinding(t *testing.T, db *sql.DB, key []byte, issuer string, revision int64, routine, passport, raw string) {
	t.Helper()
	digest := sha256.Sum256([]byte(raw))
	for _, tc := range []struct {
		name, field string
		value       any
		errorCode   string
	}{{"different_element", "elementPath", "unused", "WRITEREQUEST"}, {"other_scope", "scope", "beta", "WRITEREQUEST"}, {"different_payload", "mutationHash", strings.Repeat("0", 64), "WRITEREQUEST"}, {"different_method", "method", "GET", "WRITEREQUEST"}, {"different_id", "identifier", "other", "WRITEREQUEST"}, {"absent_clock", "dppMutationTimeNs", nil, "WRITEREQUEST"}, {"string_clock", "dppMutationTimeNs", "1700000000000000000", "WRITEREQUEST"}, {"oversized_clock", "dppMutationTimeNs", json.Number("9223372036854775808"), "WRITEREQUEST"}, {"unexpected_relationship", "subjectKeys", []string{"somebody"}, "WRITEREQUEST"}, {"old_revision", "dppRevision", revision + 1, "REVISION"}, {"unauthorized_subject", "claims", map[string]string{"iss": issuer, "sub": "reviewer"}, "DENIED"}} {
		t.Run(tc.name, func(t *testing.T) {
			tx, e := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			require.NoError(t, e)
			defer func() { _ = tx.Rollback() }()
			req := map[string]any{"method": "PATCH", "scope": "joint", "path": "/v1/dpps/" + passport, "identifier": passport, "dppRepresentation": "compressed", "dppRevision": revision, "dppMutationTimeNs": time.Now().UnixNano(), "mutationHash": hex.EncodeToString(digest[:]), "subjectKeys": []string{}, "claims": map[string]string{"iss": issuer, "sub": "restricted"}}
			if routine == "dpp_patch_element" {
				element := "$['" + compoundSection + "']['Pressure']"
				req["path"] = "/v1/dpps/" + passport + "/elements/" + element
				req["elementPath"] = element
			}
			req[tc.field] = tc.value
			bindReadTestEnvelope(t, tx, key, req)
			q, a, e := dialect.From(goqu.Func("basyx_enforcement."+routine, raw)).Select("document").Prepared(true).ToSQL()
			require.NoError(t, e)
			var got []byte
			require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, a...).Scan(&got), "ENFORCEMENT-DPP-"+tc.errorCode)
		})
	}
}

func verifyDPPSignedServiceTime(t *testing.T, f *scopeFixture) {
	t.Helper()
	service := time.Date(2026, 12, 7, 9, 0, 0, 123456789, time.UTC)
	futureHeader := service.Add(time.Second).Truncate(time.Microsecond)
	futureNano := service.Add(time.Second).In(time.FixedZone("UTC+02:30", 150*60))
	futureMember := futureNano.Format(time.RFC3339Nano)
	for _, tc := range []struct {
		header time.Time
		member *string
		want   time.Time
	}{
		{header: service.Add(-time.Second), want: service},
		{header: futureHeader, want: futureHeader.Add(time.Nanosecond)},
		{header: futureNano, want: service.Add(time.Second + time.Nanosecond)},
		{header: service.Add(-time.Second), member: &futureMember, want: service.Add(time.Second + time.Nanosecond)},
	} {
		query := dialect.Select(goqu.Func("basyx_enforcement.dpp_after_timestamp", tc.header.Format(time.RFC3339Nano), tc.member, service.UnixNano()))
		var actual string
		require.NoError(t, readRow(t, f.db, query, &actual))
		require.Equal(t, tc.want.Format(time.RFC3339Nano), actual)
	}
}

func verifyDPPFacilityRollsBack(t *testing.T, f *scopeFixture, endpoint string, token func(string, string, time.Time) string) {
	t.Helper()
	reader := map[string]string{"Authorization": "Bearer " + token("reviewer", "passport", time.Now().Add(time.Hour))}
	writer := map[string]string{"Authorization": "Bearer " + token("updateOnly", "passport", time.Now().Add(time.Hour))}
	before := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, before.Status)
	require.NotEmpty(t, before.Header.Get("ETag"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "change_dpp_candidate_projection"))
	unusable := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"test-incompatible-projection"}`), writer)
	require.Equal(t, 503, unusable.Status, string(unusable.Body))
	unchanged := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, string(before.Body), string(unchanged.Body))
	require.Equal(t, before.Header.Get("ETag"), unchanged.Header.Get("ETag"))
	sm := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(facilityTestID + "/submodels/DppMetadata"))
	q, a, e := dialect.Update("submodel_payload").Set(goqu.Record{"administrative_information_payload": `{"version":"1"}`}).Where(goqu.C("submodel_id").In(sm)).Prepared(true).ToSQL()
	require.NoError(t, e)
	_, e = f.db.ExecContext(t.Context(), q, a...)
	require.NoError(t, e)
	got := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`{"facilityId":"rollback"}`), writer)
	require.Equal(t, 503, got.Status, string(got.Body))
	after := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, after.Status, string(after.Body))
	require.Equal(t, string(before.Body), string(after.Body))
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
}

func verifyDPPFacilityConcurrentCondition(t *testing.T, endpoint, peer string, token func(string, string, time.Time) string) {
	t.Helper()
	reader := map[string]string{"Authorization": "Bearer " + token("reviewer", "passport", time.Now().Add(time.Hour))}
	initial := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, initial.Status)
	writer := map[string]string{"Authorization": "Bearer " + token("updateOnly", "passport", time.Now().Add(time.Hour)), "If-Match": initial.Header.Get("ETag")}
	start := make(chan struct{})
	results := make(chan testenv.HTTPResult, 2)
	for i, service := range []string{endpoint, peer} {
		value := []string{"first", "second"}[i]
		go func() {
			<-start
			results <- testenv.DoHTTP(t, http.MethodPatch, service, []byte(`{"facilityId":"`+value+`"}`), writer)
		}()
	}
	close(start)
	var accepted testenv.HTTPResult
	statuses := []int{}
	for range 2 {
		got := <-results
		statuses = append(statuses, got.Status)
		if got.Status == 200 {
			accepted = got
		}
	}
	require.ElementsMatch(t, []int{200, 412}, statuses)
	current := testenv.DoHTTP(t, http.MethodGet, endpoint, nil, reader)
	require.Equal(t, 200, current.Status)
	require.JSONEq(t, string(accepted.Body), string(current.Body))
	require.NotEqual(t, initial.Header.Get("ETag"), current.Header.Get("ETag"))
}

func verifyDPPWritePool(t *testing.T, f *scopeFixture) {
	t.Helper()
	open := func(dsn, scope string) error {
		db, err := common.OpenDPPWritePool(t.Context(), common.PostgresConfig{}, dsn, "dppapiservice", scope)
		if err != nil {
			return err
		}
		return (&common.PostgresPools{Writer: db}).Close()
	}
	role := policyProcessDSN(f, f.old)
	require.NoError(t, open(role, "joint"))
	require.ErrorContains(t, open(role, "other"), "DB-ENFORCEMENT-PAYLOAD")
	require.ErrorContains(t, open(policyProcessDSN(f, f.protected), "joint"), "DB-ENFORCEMENT-PAYLOAD")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_dpp_writer_test_column"))
	require.ErrorContains(t, open(role, "joint"), "DB-ENFORCEMENT-PAYLOAD")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_dpp_writer_test_column"))
	require.NoError(t, open(role, "joint"))
	if standbyAdminDSN != "" {
		replica, err := url.Parse(standbyAdminDSN)
		require.NoError(t, err)
		replica.Path = f.url.Path
		waitForFixtureReplay(t, f.db, replica)
		replica.User = url.UserPassword(f.old, "scope-integration")
		require.ErrorContains(t, open(replica.String(), "joint"), "DB-ENFORCEMENT-PAYLOAD")
	}
}

type facilityRuleCase struct {
	actor          string
	rights         []string
	allow, overlap bool
}

func facilityResponseRules() []facilityRuleCase {
	return []facilityRuleCase{{"mixed", []string{"READ", "UPDATE"}, false, false}, {"onUpdate", []string{"UPDATE"}, false, false}, {"conditionalTrue", []string{"READ", "UPDATE"}, true, false}, {"union", []string{"READ", "UPDATE"}, false, true}}
}

func verifyDPPUpdateResponseMasks(t *testing.T, reference, guarded string, token func(string, string, time.Time) string) {
	t.Helper()
	const path = "/v1/dpps/urn:pilot:mixed-visibility"
	reviewer := map[string]string{"Authorization": "Bearer " + token("reviewer", "passport", time.Now().Add(time.Hour))}
	for _, tc := range facilityResponseRules() {
		t.Run(tc.actor, func(t *testing.T) {
			for _, base := range []string{reference, guarded} {
				actor := map[string]string{"Authorization": "Bearer " + token(tc.actor, "passport", time.Now().Add(time.Hour))}
				before := testenv.DoHTTP(t, http.MethodGet, base+path, nil, reviewer)
				require.Equal(t, 200, before.Status)
				actor["If-Match"] = before.Header.Get("ETag")
				response := testenv.DoHTTP(t, http.MethodPatch, base+path, []byte(`{"facilityId":"`+tc.actor+`"}`), actor)
				require.Equal(t, 200, response.Status, string(response.Body))
				var doc map[string]any
				require.NoError(t, json.Unmarshal(response.Body, &doc))
				full := testenv.DoHTTP(t, http.MethodGet, base+path, nil, reviewer)
				require.Equal(t, 200, full.Status)
				var persisted map[string]any
				require.NoError(t, json.Unmarshal(full.Body, &persisted))
				require.Equal(t, tc.actor, persisted["facilityId"])
				if !tc.allow && !tc.overlap {
					delete(persisted, "facilityId")
				}
				require.Equal(t, persisted, doc)
				tag := response.Header.Get("ETag")
				require.Regexp(t, `^"[0-9]+-[0-9a-f]{16}"$`, tag)
				require.Contains(t, full.Header.Get("ETag"), strings.Trim(tag, `"`))
				require.NotEqual(t, before.Header.Get("ETag"), full.Header.Get("ETag"))
			}
		})
	}
}
