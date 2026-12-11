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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const dppHistoryID = "urn:pilot:history/%sample"
const dppHistoryLiveID = "urn:pilot:history-live"
const dppHistoryNestedID = "urn:pilot:history-nested"
const dppHistoryMultiID = "urn:pilot:history-multi"
const dppHistoryAuditSection = "urn:spec:history-audit"
const dppHistoryMetadataID = "urn:pilot:history-metadata-only"
const dppHistorySection = "urn:spec:history-test"
const dppHistoryExternalID = "urn:pilot:history-external-file"
const dppHistoryRelativeID = "urn:pilot:history-relative-file"
const dppHistoryExternalURL = "https://example.test/technical%20manual.pdf?version=1"
const dppHistoryExternalReplacement = "https://example.test/technical%20manual.pdf?version=2"
const dppHistoryPath = "/v1/dppsByIdAndDate/"

const dppHistoryPolicy = `{"AllAccessPermissionRules":{"rules":[
 {"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByIdAndDate/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"dated"}]}},
 {"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByIdAndDate/*"}],"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"row"}]},{"$eq":[{"$field":"$aas#idShort"},{"$strVal":"Dpp"}]}]}},
 {"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByIdAndDate/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"mask"}]},"FILTERLIST":[{"FRAGMENT":"$sme.facilityId#value","CONDITION":{"$boolean":true}}]},
 {"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByIdAndDate/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"overlap"}]},"FILTERLIST":[{"FRAGMENT":"$sme.facilityId#value","CONDITION":{"$boolean":false}}]},
 {"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByIdAndDate/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"overlap"}]}}
 ]}}`

type dppHistoryDates struct {
	before, created, updated, deleted, nested, metadataOnly             time.Time
	multiInitial, multiSelected, fileInitial, fileUpdated, fileRelative time.Time
	aliasInitial, aliasUpdated, aliasDeleted                            time.Time
}

func TestDatedPassportUsesOnlyAuthorizedHistoricalVersions(t *testing.T) {
	f := newFixture(t)
	dates := seedDPPHistory(t, f)
	issuer, token := recorderTestIdentity(t)
	dir := t.TempDir()
	file := privateFile(t, dir, "rules.json", []byte(dppHistoryPolicy))
	env := dppProcessEnvironment(t, dir, file, issuer, false)
	calls := datedPassportRequests(dates)

	expected := make(map[string]testenv.HTTPResult)
	t.Run("ordinary_before_migration", func(t *testing.T) {
		endpoint := startPolicyService(t, processBinary(t, "dppapiservice"), slices.Concat(env, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + f.url.String()}))
		for _, tc := range calls {
			answer := callDatedPassport(t, endpoint, token, tc)
			require.Equal(t, tc.legacy, answer.Status, string(answer.Body))
			expected[tc.name] = answer
		}
		require.Contains(t, string(expected["creation"].Body), "original-value")
		require.Contains(t, string(expected["update"].Body), "changed-value")
		require.NotContains(t, string(expected["creation"].Body), "changed-value")
		require.Contains(t, string(expected["nested-compressed"].Body), `"Modes":["auto","manual"]`)
		require.Contains(t, string(expected["nested-full"].Body), `"objectType":"MultiLanguageDataElement"`)
		require.Contains(t, string(expected["nested-full"].Body), `"objectType":"MultiValuedDataElement"`)
		require.Contains(t, string(expected["alias-initial-compressed"].Body), "https://example.test/manual.pdf")
		require.Contains(t, string(expected["alias-initial-full"].Body), "urn:spec:technical")
		require.Contains(t, string(expected["alias-updated-compressed"].Body), dppHistoryExternalReplacement)
		require.Contains(t, string(expected["alias-updated-full"].Body), "Una Cosa")
		require.NotContains(t, string(expected["alias-updated-compressed"].Body), "https://example.test/manual.pdf")
		require.Contains(t, string(expected["multi-initial-compressed"].Body), `"Property":"archived-content"`)
		require.Contains(t, string(expected["multi-initial-compressed"].Body), `"Label":"Production"`)
		require.NotContains(t, string(expected["multi-selected-compressed"].Body), `"Property":"archived-content"`)
		require.Contains(t, string(expected["multi-selected-compressed"].Body), `"Label":"Production"`)
		require.Contains(t, string(expected["file-created-compressed"].Body), dppHistoryExternalURL)
		require.Contains(t, string(expected["file-created-compressed"].Body), `"resourceTitle":"Technical manual"`)
		require.Contains(t, string(expected["file-created-compressed"].Body), `"language":"en-GB"`)
		require.Contains(t, string(expected["file-created-full"].Body), `"objectType":"RelatedResource"`)
		require.Contains(t, string(expected["file-updated-compressed"].Body), dppHistoryExternalReplacement)
		require.NotContains(t, string(expected["file-updated-compressed"].Body), dppHistoryExternalURL)
	})
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := migrateDPPHistoryReader(t, f, file)
	assertDPPHistoryPrivileges(t, f)
	endpoint := startRestrictedDPPAt(t, f, dir, env, key, policyProcessDSN(f, f.protected))
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			answer := callDatedPassport(t, endpoint, token, tc)
			require.Equal(t, tc.guarded, answer.Status, string(answer.Body))
			if tc.guarded == http.StatusOK {
				require.Equal(t, expected[tc.name].Body, answer.Body)
			}
		})
	}
	t.Run("corrupt_payload_fails_closed", func(t *testing.T) {
		corruptHistoricalDPPDelta(t, f.db)
		query := datedPassportRequests(dates)[1].path
		reply := callDatedPassport(t, endpoint, token, datedPassportCase{path: query, actor: "dated"})
		require.Equal(t, http.StatusInternalServerError, reply.Status)
		require.Contains(t, string(reply.Body), "DPP-READDATE-INTEGRITY")
	})
}

func migrateDPPHistoryReader(t *testing.T, f *scopeFixture, file string) []byte {
	t.Helper()
	keys := f.installReadKeys(t, f.protected)
	key, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	scopes := f.split()
	scopes[0].Name = "joint"
	scopes[0].Readers = nil
	scopes[0].Controllers = []string{f.reader}
	scopes[0].DPPReaders = []string{f.protected}
	scopes[0].StartupPublisher = f.alpha
	scopes[0].DPPPolicyFile = file
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha"}}))
	return key
}

func seedDPPHistory(t *testing.T, f *scopeFixture) (dates dppHistoryDates) {
	t.Helper()
	t.Run("seed_real_audit_history", func(t *testing.T) {
		endpoint := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
			"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "POSTGRES_DSN=" + f.url.String(),
			"BASYX_HISTORY_MODE=audit", "BASYX_HISTORY_IMMUTABILITY=none", "BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL=10",
			"BASYX_HISTORY_RETENTION_DAYS=0", "BASYX_HISTORY_EVIDENCE_PROVIDER=none", "BASYX_HISTORY_INTEGRITY_ANCHOR_PROVIDER=none",
		})
		seedDPPWithHeader(t, endpoint, dppHistoryID, "historic-product", map[string]any{
			"contentSpecificationIds": []string{dppHistorySection}, "facilityId": "original",
			dppHistorySection: map[string]any{"Property": "original-value", "Retained": "retained-value"},
		})
		first, created := dppFixtureHistoryBounds(t, f.db, dppHistoryID)
		dates.before, dates.created = first.Add(-time.Microsecond), created
		live := endpoint + "/v1/dpps/" + url.PathEscape(dppHistoryID)
		body, err := json.Marshal(map[string]any{dppHistorySection: map[string]any{"Property": "changed-value"}})
		require.NoError(t, err)
		changed := testenv.DoHTTP(t, http.MethodPatch, live, body, nil)
		require.Equal(t, http.StatusOK, changed.Status, string(changed.Body))
		_, dates.updated = dppFixtureHistoryBounds(t, f.db, dppHistoryID)
		deleted := testenv.DoHTTP(t, http.MethodDelete, live, nil, nil)
		require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
		_, dates.deleted = dppFixtureHistoryBounds(t, f.db, dppHistoryID)
		seedDPPWithHeader(t, endpoint, dppHistoryLiveID, "still-live", nil)
		seedDPPWithHeader(t, endpoint, dppHistoryNestedID, "nested-history", map[string]any{
			"contentSpecificationIds": []string{dppHistorySection},
			dppHistorySection: map[string]any{
				"Assembly": map[string]any{
					"Modes":   []string{"auto", "manual"},
					"Details": map[string]any{"Enabled": true, "Rating": 12},
				},
				"Translations": []map[string]string{
					{"language": "en", "value": "Motor <1>"},
					{"language": "de", "value": "Antrieb"},
				},
				"Signals": []map[string]any{
					{"Label": "high", "Limit": 60},
					{"Label": "low", "Limit": 5},
				},
			},
		})
		_, dates.nested = dppFixtureHistoryBounds(t, f.db, dppHistoryNestedID)
		seedDPPWithHeader(t, endpoint, dppHistoryMetadataID, "metadata-only", nil)
		_, dates.metadataOnly = dppFixtureHistoryBounds(t, f.db, dppHistoryMetadataID)
		dates.multiInitial, dates.multiSelected = seedMultiDPPHistory(t, f, endpoint)
		dates.fileInitial, dates.fileUpdated = seedExternalDPPHistory(t, f, endpoint)
		dates.aliasInitial, dates.aliasUpdated, dates.aliasDeleted = seedAliasedDPPHistory(t, f, endpoint)
		seedDPPWithHeader(t, endpoint, dppHistoryRelativeID, "history-relative", map[string]any{
			"contentSpecificationIds": []string{dppHistorySection},
			dppHistorySection:         map[string]any{"Manual": map[string]string{"url": "/documents/manual.pdf", "contentType": "application/pdf"}},
		})
		_, dates.fileRelative = dppFixtureHistoryBounds(t, f.db, dppHistoryRelativeID)
	})
	var deltas int
	selection := dialect.From("submodel_history").Select(goqu.COUNT("*")).Where(
		goqu.Func("starts_with", goqu.C("identifier"), dppHistoryID+"/submodels/"), goqu.C("payload_type").Eq("diff"))
	require.NoError(t, readRow(t, f.db, selection, &deltas))
	require.Positive(t, deltas)
	return dates
}

func seedMultiDPPHistory(t *testing.T, f *scopeFixture, endpoint string) (time.Time, time.Time) {
	t.Helper()
	seedDPPWithHeader(t, endpoint, dppHistoryMultiID, "multi-member", map[string]any{
		"contentSpecificationIds": []string{dppHistorySection, dppHistoryAuditSection},
		dppHistorySection:         map[string]any{"Property": "archived-content"},
		dppHistoryAuditSection:    map[string]any{"Stages": []map[string]string{{"Label": "Pilot"}, {"Label": "Production"}}},
	})
	_, initial := dppFixtureHistoryBounds(t, f.db, dppHistoryMultiID)
	body, err := json.Marshal(map[string]any{"contentSpecificationIds": []string{dppHistoryAuditSection}})
	require.NoError(t, err)
	reply := testenv.DoHTTP(t, http.MethodPatch, endpoint+"/v1/dpps/"+url.PathEscape(dppHistoryMultiID), body, nil)
	require.Equal(t, http.StatusOK, reply.Status, string(reply.Body))
	_, selected := dppFixtureHistoryBounds(t, f.db, dppHistoryMultiID)
	return initial, selected
}

func seedExternalDPPHistory(t *testing.T, f *scopeFixture, endpoint string) (time.Time, time.Time) {
	t.Helper()
	file := func(resourceURL string) map[string]string {
		return map[string]string{"url": resourceURL, "contentType": "application/pdf", "resourceTitle": "Technical manual", "language": "en-GB"}
	}
	seedDPPWithHeader(t, endpoint, dppHistoryExternalID, "history-external", map[string]any{
		"contentSpecificationIds": []string{dppHistorySection, dppHistoryAuditSection},
		dppHistorySection:         map[string]any{"Documents": map[string]any{"Manual": file(dppHistoryExternalURL)}},
		dppHistoryAuditSection:    map[string]any{"Evidence": "archived"},
	})
	_, initial := dppFixtureHistoryBounds(t, f.db, dppHistoryExternalID)
	body, err := json.Marshal(map[string]any{
		dppHistorySection: map[string]any{"Documents": map[string]any{"Manual": file(dppHistoryExternalReplacement)}},
	})
	require.NoError(t, err)
	reply := testenv.DoHTTP(t, http.MethodPatch, endpoint+"/v1/dpps/"+url.PathEscape(dppHistoryExternalID), body, nil)
	require.Equal(t, http.StatusOK, reply.Status, string(reply.Body))
	_, updated := dppFixtureHistoryBounds(t, f.db, dppHistoryExternalID)
	return initial, updated
}

func seedAliasedDPPHistory(t *testing.T, f *scopeFixture, endpoint string) (time.Time, time.Time, time.Time) {
	t.Helper()
	seedAliasedTypedPassport(t, endpoint)
	_, initial := dppFixtureHistoryBounds(t, f.db, aliasedTypedDPPID)
	path := endpoint + "/v1/dpps/" + url.PathEscape(aliasedTypedDPPID)
	body := []byte(`{"urn:spec:technical":{"manual":{"url":"` + dppHistoryExternalReplacement + `","contentType":"application/pdf","resourceTitle":"User Manual","language":"en-GB"}}}`)
	updated := testenv.DoHTTP(t, http.MethodPatch, path, body, nil)
	require.Equal(t, http.StatusOK, updated.Status, string(updated.Body))
	_, changed := dppFixtureHistoryBounds(t, f.db, aliasedTypedDPPID)
	deleted := testenv.DoHTTP(t, http.MethodDelete, path, nil, nil)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	_, removed := dppFixtureHistoryBounds(t, f.db, aliasedTypedDPPID)
	return initial, changed, removed
}

func corruptHistoricalDPPDelta(t *testing.T, db *sql.DB) {
	t.Helper()
	var id int64
	var encoded []byte
	query := dialect.From(goqu.T("submodel_history").As("h")).
		Join(goqu.T("submodel_history_payload").As("p"), goqu.On(goqu.I("h.history_id").Eq(goqu.I("p.history_id")))).
		Select(goqu.I("h.history_id"), goqu.I("p.diff")).
		Where(goqu.Func("starts_with", goqu.I("h.identifier"), dppHistoryID+"/submodels/"), goqu.I("p.diff").IsNotNull()).
		Order(goqu.I("h.history_id").Desc()).Limit(1)
	require.NoError(t, readRow(t, db, query, &id, &encoded))
	var patch []map[string]any
	require.NoError(t, json.Unmarshal(encoded, &patch))
	patch = append(patch, map[string]any{"op": "add", "path": "/testOnlyUnverified", "value": true})
	payload, err := json.Marshal(patch)
	require.NoError(t, err)
	statement, args, err := dialect.Update("submodel_history_payload").Set(goqu.Record{"diff": goqu.Cast(goqu.V(string(payload)), "jsonb")}).
		Where(goqu.C("history_id").Eq(id)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), statement, args...)
	require.NoError(t, err)
}

func dppFixtureHistoryBounds(t *testing.T, db *sql.DB, passport string) (time.Time, time.Time) {
	t.Helper()
	shell := dialect.From("aas_history").Select("valid_from").Where(goqu.C("identifier").Eq(passport))
	members := dialect.From("submodel_history").Select("valid_from").Where(
		goqu.Func("starts_with", goqu.C("identifier"), passport+"/submodels/"))
	bounds := dialect.From(shell.UnionAll(members).As("events")).
		Select(goqu.MIN("valid_from"), goqu.MAX("valid_from"))
	var first, last time.Time
	require.NoError(t, readRow(t, db, bounds, &first, &last), "archived timestamps for %q", passport)
	return first.UTC(), last.UTC()
}

type datedPassportCase struct {
	name, path, actor string
	legacy, guarded   int
}

func datedPassportRequests(dates dppHistoryDates) []datedPassportCase {
	point := func(id string, at time.Time, representation string) string {
		return dppHistoryPath + url.PathEscape(id) + "?" + url.Values{"date": {at.Format(time.RFC3339Nano)}, "representation": {representation}}.Encode()
	}
	updated := point(dppHistoryID, dates.updated, "compressed")
	return []datedPassportCase{
		{"creation", point(dppHistoryID, dates.created, "compressed"), "dated", 200, 200},
		{"update", updated, "dated", 200, 200},
		{"full-offset", point(dppHistoryID, dates.updated.In(time.FixedZone("offset", 20700)), "full"), "dated", 200, 200},
		{"before", point(dppHistoryID, dates.before, "compressed"), "dated", 404, 404},
		{"deleted", point(dppHistoryID, dates.deleted, "compressed"), "dated", 404, 404},
		{"missing", point("urn:pilot:absent", dates.created, "compressed"), "dated", 404, 404},
		{"field", updated, "row", 404, 404},
		{"surviving-filter", updated, "mask", 404, 404},
		{"unrestricted-overlap", updated, "overlap", 200, 200},
		{"nested-compressed", point(dppHistoryNestedID, dates.nested, "compressed"), "dated", 200, 200},
		{"nested-full", point(dppHistoryNestedID, dates.nested, "full"), "dated", 200, 200},
		{"alias-initial-compressed", point(aliasedTypedDPPID, dates.aliasInitial, "compressed"), "dated", 200, 200},
		{"alias-initial-full", point(aliasedTypedDPPID, dates.aliasInitial, "full"), "dated", 200, 200},
		{"alias-updated-compressed", point(aliasedTypedDPPID, dates.aliasUpdated, "compressed"), "dated", 200, 200},
		{"alias-updated-full", point(aliasedTypedDPPID, dates.aliasUpdated, "full"), "dated", 200, 200},
		{"alias-deleted", point(aliasedTypedDPPID, dates.aliasDeleted, "full"), "dated", 404, 404},
		{"alias-filtered", point(aliasedTypedDPPID, dates.aliasUpdated, "compressed"), "mask", 404, 404},
		{"metadata-only-compressed", point(dppHistoryMetadataID, dates.metadataOnly, "compressed"), "dated", 200, 200},
		{"metadata-only-full", point(dppHistoryMetadataID, dates.metadataOnly, "full"), "dated", 200, 200},
		{"multi-initial-compressed", point(dppHistoryMultiID, dates.multiInitial, "compressed"), "dated", 200, 200},
		{"multi-initial-full", point(dppHistoryMultiID, dates.multiInitial, "full"), "dated", 200, 200},
		{"multi-selected-compressed", point(dppHistoryMultiID, dates.multiSelected, "compressed"), "dated", 200, 200},
		{"multi-selected-full", point(dppHistoryMultiID, dates.multiSelected, "full"), "dated", 200, 200},
		{"file-created-compressed", point(dppHistoryExternalID, dates.fileInitial, "compressed"), "dated", 200, 200},
		{"file-created-full", point(dppHistoryExternalID, dates.fileInitial, "full"), "dated", 200, 200},
		{"file-updated-compressed", point(dppHistoryExternalID, dates.fileUpdated, "compressed"), "dated", 200, 200},
		{"file-updated-full", point(dppHistoryExternalID, dates.fileUpdated, "full"), "dated", 200, 200},
		{"file-filtered", point(dppHistoryExternalID, dates.fileInitial, "full"), "mask", 404, 404},
		{"file-denied", point(dppHistoryExternalID, dates.fileInitial, "compressed"), "outsider", 403, 403},
		{"file-relative-held", point(dppHistoryRelativeID, dates.fileRelative, "compressed"), "dated", 200, 503},
		{"denied", updated, "outsider", 403, 403},
		{"zero-date", point(dppHistoryLiveID, time.Time{}, "compressed"), "dated", 404, 404},
		{"current-route", "/v1/dpps/" + dppHistoryLiveID, "dated", 403, 403},
		{"malformed", dppHistoryPath + dppHistoryLiveID + "?date=invalid", "dated", 400, 400},
		{"malformed-denied", dppHistoryPath + dppHistoryLiveID + "?date=invalid", "outsider", 403, 403},
	}
}

func callDatedPassport(t *testing.T, endpoint string, token dppToken, tc datedPassportCase) testenv.HTTPResult {
	t.Helper()
	headers := dppHeaders(token, tc.actor)
	headers["If-None-Match"] = "*"
	headers["If-Match"] = `"stale"`
	reply := testenv.DoHTTP(t, http.MethodGet, endpoint+tc.path, nil, headers)
	require.Empty(t, reply.Header.Get("ETag"))
	return reply
}

func assertDPPHistoryPrivileges(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, table := range []string{"aas_history", "aas_history_payload", "submodel_history", "submodel_history_payload"} {
		var accessible bool
		q := dialect.Select(goqu.Or(goqu.Func("has_table_privilege", f.protected, table, "SELECT"),
			goqu.Func("has_any_column_privilege", f.protected, table, "SELECT")))
		require.NoError(t, readRow(t, f.db, q, &accessible))
		require.False(t, accessible, table)
	}
	var callable bool
	fn := "basyx_enforcement.dpp_history_compound_read(text[],text,timestamp with time zone,text)"
	query := dialect.Select(goqu.Func("has_function_privilege", f.protected, fn, "EXECUTE"))
	require.NoError(t, readRow(t, f.db, query, &callable))
	require.False(t, callable)
}
