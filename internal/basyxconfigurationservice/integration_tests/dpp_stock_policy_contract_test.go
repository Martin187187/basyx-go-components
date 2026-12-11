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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	stockDPPPolicyPath = "../../../internal/dppapiservice/integration_tests/security_env/access-rules.json"
	stockVisibleDPP    = "https://www.example.org/dpp/security-search-a"
	stockHiddenDPP     = "https://www.example.org/dpp/security-search-b"
	stockNextDPP       = "https://www.example.org/dpp/security-search-c"
	stockElementDPP    = "https://www.example.org/dpp/security-stock-element"
	stockSharedProduct = "urn:pilot:stock:shared"
	stockNextProduct   = "urn:pilot:stock:next"
)

func TestStockDPPFileOnBoundedOrdinaryRoutes(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	var dates [2]time.Time
	for i, fixture := range []*scopeFixture{legacy, candidate} {
		t.Run([]string{"seed_legacy", "seed_candidate"}[i], func(t *testing.T) {
			dates[i] = seedStockDPP(t, fixture)
		})
	}
	issuer, sign := testTokenIssuer(t)
	token := func(role, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": role, "role": role, "exp": expiry.Unix()})
	}
	dir := t.TempDir()
	raw, err := os.ReadFile(stockDPPPolicyPath)
	require.NoError(t, err)
	file := privateFile(t, dir, "access-rules.json", raw)
	env := dppProcessEnvironment(t, dir, file, issuer, false)
	legacyURL := startPolicyService(t, processBinary(t, "dppapiservice"), slices.Concat(env, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + legacy.url.String()}))
	guardedURL := startStockGuardedDPP(t, candidate, dir, file, env)
	verifyStockPassportReads(t, [2]string{legacyURL, guardedURL}, dates, token)
	for _, service := range []sequenceEndpoint{{legacy, legacyURL}, {candidate, guardedURL}} {
		verifyStockPassportWrites(t, service, token)
		verifyStockPassportDelete(t, service, token)
	}
}

func seedStockDPP(t *testing.T, fixture *scopeFixture) time.Time {
	t.Helper()
	seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
		"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "POSTGRES_DSN=" + fixture.url.String(),
		"BASYX_HISTORY_MODE=audit", "BASYX_HISTORY_IMMUTABILITY=none", "BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL=10",
		"BASYX_HISTORY_RETENTION_DAYS=0", "BASYX_HISTORY_EVIDENCE_PROVIDER=none", "BASYX_HISTORY_INTEGRITY_ANCHOR_PROVIDER=none",
	})
	seedDPPWithHeader(t, seed, stockVisibleDPP, stockSharedProduct, map[string]any{"facilityId": "visible"})
	seedDPPWithHeader(t, seed, stockNextDPP, stockNextProduct, nil)
	withSection := map[string]any{
		"facilityId": "full-state", "contentSpecificationIds": []string{compoundSection},
		compoundSection: map[string]string{"Pressure": "initial"},
	}
	seedDPPWithHeader(t, seed, stockHiddenDPP, stockSharedProduct, withSection)
	seedDPPWithHeader(t, seed, stockElementDPP, "urn:pilot:stock:element", withSection)
	_, cutoff := dppFixtureHistoryBounds(t, fixture.db, stockVisibleDPP)
	return cutoff
}

func startStockGuardedDPP(t *testing.T, f *scopeFixture, dir, file string, env []string) string {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	readKey, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	scopes := []scope{{Name: "joint", Logins: []string{f.alpha}, Controllers: []string{f.reader}, DPPReaders: []string{f.protected},
		DPPWriters: []string{f.old}, DPPPolicyFile: file, StartupPublisher: f.alpha}}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	env = slices.Concat(env, []string{"RLS_PV_DPP_WRITER_DSN=" + policyProcessDSN(f, f.old),
		"RLS_PV_DPP_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.old]))})
	return startRestrictedDPPAt(t, f, dir, env, readKey, policyProcessDSN(f, f.protected))
}

func stockElementPath(passport, leaf string) string {
	return "/v1/dpps/" + url.PathEscape(passport) + "/elements/" + url.PathEscape("$['"+compoundSection+"']['"+leaf+"']")
}

func verifyStockPassportReads(t *testing.T, endpoints [2]string, dates [2]time.Time, token dppToken) {
	t.Helper()
	for _, tc := range []struct {
		name, actor, method, path, body, expected string
		status                                    int
	}{
		{"direct-visible", "martin", http.MethodGet, "/v1/dpps/" + url.PathEscape(stockVisibleDPP), "", "visible", 200},
		{"direct-hidden", "martin", http.MethodGet, "/v1/dpps/" + url.PathEscape(stockHiddenDPP), "", "", 404},
		{"direct-viewer", "viewer", http.MethodGet, "/v1/dpps/" + url.PathEscape(stockHiddenDPP), "", "full-state", 200},
		{"direct-element-only", "elementreader", http.MethodGet, "/v1/dpps/" + url.PathEscape(stockElementDPP), "", "", 403},
		{"single-visible", "martin", http.MethodGet, "/v1/dppsByProductId/" + url.PathEscape(stockSharedProduct), "", "visible", 200},
		{"single-conflict", "viewer", http.MethodGet, "/v1/dppsByProductId/" + url.PathEscape(stockSharedProduct), "", "", 409},
		{"plural-first", "martin", http.MethodPost, "/v1/dppsByProductIds?limit=1", stockProductRequest(), `"cursor":"` + stockVisibleDPP + `"`, 200},
		{"plural-next", "martin", http.MethodPost, "/v1/dppsByProductIds?limit=1&cursor=" + url.QueryEscape(stockVisibleDPP), stockProductRequest(), stockNextDPP, 200},
		{"element-positive", "elementreader", http.MethodGet, stockElementPath(stockElementDPP, "Pressure"), "", `"initial"`, 200},
		{"element-stock-filter", "martin", http.MethodGet, stockElementPath(stockElementDPP, "Pressure"), "", `"initial"`, 200},
		{"element-hidden", "martin", http.MethodGet, stockElementPath(stockHiddenDPP, "Pressure"), "", "", 404},
		{"element-hidden-missing-leaf", "martin", http.MethodGet, stockElementPath(stockHiddenDPP, "Missing"), "", "", 404},
		{"element-visible-to-viewer", "viewer", http.MethodGet, stockElementPath(stockHiddenDPP, "Pressure"), "", `"initial"`, 200},
		{"element-decoded-separator", "elementreader", http.MethodGet, "/v1/dpps/" + url.PathEscape(stockElementDPP+"/elements/Pressure"), "", "", 403},
		{"dated-unfiltered", "viewer", http.MethodGet, dppHistoryPath + url.PathEscape(stockVisibleDPP), "", "visible", 200},
		{"dated-filtered", "martin", http.MethodGet, dppHistoryPath + url.PathEscape(stockVisibleDPP), "", "", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paired [2]testenv.HTTPResult
			for i, endpoint := range endpoints {
				path := tc.path
				if tc.name == "dated-unfiltered" || tc.name == "dated-filtered" {
					path += "?" + url.Values{"date": {dates[i].Format(time.RFC3339Nano)}}.Encode()
				}
				paired[i] = testenv.DoHTTP(t, tc.method, endpoint+path, []byte(tc.body), dppHeaders(token, tc.actor))
				require.Equal(t, tc.status, paired[i].Status, string(paired[i].Body))
			}
			if tc.status != http.StatusOK {
				require.Empty(t, paired[1].Header.Get("ETag"))
				if tc.name == "element-hidden" || tc.name == "element-hidden-missing-leaf" {
					require.Equal(t, directDPPError(t, paired[0].Body), directDPPError(t, paired[1].Body))
				}
				return
			}
			require.Contains(t, string(paired[1].Body), tc.expected)
			require.JSONEq(t, string(paired[0].Body), string(paired[1].Body))
		})
	}
}

func stockProductRequest() string {
	return fmt.Sprintf(`{"productIds":[%q,%q]}`, stockSharedProduct, stockNextProduct)
}

func verifyStockPassportWrites(t *testing.T, service sequenceEndpoint, token dppToken) {
	t.Helper()
	const createBody = `{"digitalProductPassportId":"urn:pilot:stock:created","uniqueProductIdentifier":"urn:pilot:stock:created-product","granularity":"Item","dppSchemaVersion":"1.0.0","dppStatus":"active","lastUpdate":"2026-07-02T03:04:05Z","economicOperatorId":"operator-123"}`
	created := testenv.DoHTTP(t, http.MethodPost, service.url+"/v1/dpps", []byte(createBody), dppHeaders(token, "editor"))
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	visible := service.url + "/v1/dpps/" + url.PathEscape(stockVisibleDPP)
	body := []byte(`{"facilityId":"new"}`)
	denied := testenv.DoHTTP(t, http.MethodPatch, visible, body, dppHeaders(token, "viewer"))
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	patched := testenv.DoHTTP(t, http.MethodPatch, visible, body, dppHeaders(token, "editor"))
	require.Equal(t, http.StatusOK, patched.Status, string(patched.Body))
	require.Contains(t, string(patched.Body), `"facilityId":"new"`)
	replaced := testenv.DoHTTP(t, http.MethodPatch, service.url+stockElementPath(stockElementDPP, "Pressure"), []byte(`"changed"`), dppHeaders(token, "editor"))
	require.Equal(t, http.StatusOK, replaced.Status, string(replaced.Body))
	require.JSONEq(t, `"changed"`, string(replaced.Body))
}

func verifyStockPassportDelete(t *testing.T, service sequenceEndpoint, token dppToken) {
	t.Helper()
	hidden := service.url + "/v1/dpps/" + url.PathEscape(stockHiddenDPP)
	deleted := testenv.DoHTTP(t, http.MethodDelete, hidden, nil, dppHeaders(token, "martin"))
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	var shells, retained int
	require.NoError(t, readRow(t, service.f.db, dialect.From("aas").Where(goqu.C("aas_id").Eq(stockHiddenDPP)).Select(goqu.COUNT("*")), &shells))
	require.NoError(t, readRow(t, service.f.db, dialect.From("submodel").Where(goqu.C("submodel_identifier").Eq(stockHiddenDPP+"/submodels/DppMetadata")).Select(goqu.COUNT("*")), &retained))
	require.Zero(t, shells)
	require.Zero(t, retained)
}

func TestDPPIdentifierExclusionCombinesCompleteReadRules(t *testing.T) {
	f := newFixture(t)
	const excludeA = `[{"FRAGMENT":"$sme.digitalProductPassportId#value","CONDITION":{"$boolean":false},"dppIdentifierExclusion":"A"}]`
	const excludeB = `[{"FRAGMENT":"$sme.digitalProductPassportId#value","CONDITION":{"$boolean":false},"dppIdentifierExclusion":"B"}]`
	const hideIDShort = `[{"FRAGMENT":"$sme.digitalProductPassportId#idShort","CONDITION":{"$boolean":false}}]`
	const hideValue = `[{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}}]`
	for _, tc := range []struct {
		name    string
		filters []json.RawMessage
		blocked bool
	}{
		{"conditional", []json.RawMessage{json.RawMessage(excludeA)}, true},
		{"independent-complete-rule", []json.RawMessage{json.RawMessage(excludeA), json.RawMessage(`[]`)}, false},
		{"different-exclusions", []json.RawMessage{json.RawMessage(excludeA), json.RawMessage(excludeB)}, false},
		{"same-exclusion", []json.RawMessage{json.RawMessage(excludeA), json.RawMessage(excludeA)}, true},
		{"split-complete-path", []json.RawMessage{json.RawMessage(excludeA), json.RawMessage(hideIDShort), json.RawMessage(hideValue)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(tc.filters)
			require.NoError(t, err)
			rules := dialect.From(goqu.Func("jsonb_array_elements", goqu.Cast(goqu.V(string(encoded)), "jsonb")).As("entry")).
				Select(goqu.Func("array_agg", goqu.I("entry.value")).As("filters")).As("rules")
			filters := goqu.I("rules.filters")
			for _, passport := range []string{"A", "B"} {
				var blocked *string
				var masks []byte
				query := dialect.From(rules).Select(goqu.Func("basyx_enforcement.dpp_identifier_exclusion", filters),
					goqu.Func("basyx_enforcement.dpp_complete_field_masks", goqu.Func("basyx_enforcement.dpp_identifier_filters", filters, passport)))
				require.NoError(t, readRow(t, f.db, query, &blocked, &masks))
				if tc.blocked {
					require.NotNil(t, blocked)
					require.Equal(t, "A", *blocked)
				} else {
					require.Nil(t, blocked)
				}
				want := `{}`
				if tc.blocked && passport == "A" {
					want = `{"$sme.digitalProductPassportId#value":true}`
				}
				require.JSONEq(t, want, string(masks))
			}
		})
	}
}
