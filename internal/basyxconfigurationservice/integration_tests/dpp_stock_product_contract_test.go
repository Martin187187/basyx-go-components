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
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const exactStockSharedProduct = "https://www.example.org/products/security-search"
const exactStockHiddenProduct = "https://www.example.org/products/security-search-hidden"
const exactStockAliasID = "https://www.example.org/dpp/security-product-alias"
const exactStockAliasProduct = "https://www.example.org/products/security-product-alias%2F+"

const exactStockProductPayload = `{
  "facilityId":"facility-456",
  "contentSpecificationIds":["urn:example:semantic:technical-data","https://admin-shell.io/idta/CarbonFootprint/CarbonFootprint/1/0"],
  "urn:example:semantic:technical-data":{
    "manufacturerName":"Acme GmbH","warrantyMonths":24,"energyClass":"A",
    "productDescription":[{"language":"en-IE","value":"One Thing"},{"language":"es-ES","value":"Una Cosa"}],
    "serialNumbers":["SN-001","SN-002"],"dimensions":{"widthMm":120,"heightMm":80},
    "manual":{"url":"https://example.test/manual.pdf","contentType":"application/pdf","language":"en-GB","resourceTitle":"User Manual"}
  },
  "https://admin-shell.io/idta/CarbonFootprint/CarbonFootprint/1/0":{
    "PcfCo2eq":4180.75,"ReferenceImpactUnitForCalculation":"kg CO2e","PcfCalculationMethods":["ISO 14067"]
  }
}`

func TestStockDPPSingleProductOnExactThreeMemberGraph(t *testing.T) {
	legacy, candidate := newFixture(t), newFixture(t)
	for i, fixture := range []*scopeFixture{legacy, candidate} {
		t.Run([]string{"seed_legacy", "seed_candidate"}[i], func(t *testing.T) {
			seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
				"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + fixture.url.String(),
			})
			seedExactStockProducts(t, fixture, seed)
		})
	}
	issuer, sign := testTokenIssuer(t)
	token := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": actor, "exp": expiry.Unix()})
	}
	raw, err := os.ReadFile(stockDPPPolicyPath)
	require.NoError(t, err)
	dir := t.TempDir()
	file := privateFile(t, dir, "access-rules.json", raw)
	require.NoError(t, candidate.executeFixture(t.Context(), candidate.db, "restrict_policy_follower"))
	key := migrateDPPHistoryReader(t, candidate, file)
	var rawRowsAllowed bool
	require.NoError(t, readRow(t, candidate.db, dialect.Select(goqu.Func("has_function_privilege", candidate.protected,
		"basyx_enforcement.dpp_current_section_rows(bigint[])", "EXECUTE")), &rawRowsAllowed))
	require.False(t, rawRowsAllowed)
	seedProductScopeGrants(t, legacy.db, nil, issuer)
	seedProductScopeGrants(t, candidate.service(t, candidate.alpha, "joint"), candidate.service(t, candidate.beta, "beta"), issuer)
	ref, guard := startDPPLookupPair(t, legacy, candidate, dir, file, issuer, key, true)
	verifyPublicStockProducts(t, ref, guard, token)
	verifyStockProductScopes(t, guard, token)
	verifyHiddenStockProduct(t, legacy, candidate, ref, guard, token)
}

func seedExactStockProducts(t *testing.T, fixture *scopeFixture, endpoint string) {
	t.Helper()
	var content map[string]any
	require.NoError(t, json.Unmarshal([]byte(exactStockProductPayload), &content))
	const removed = "https://www.example.org/dpp/security-search-c"
	for _, id := range []string{stockVisibleDPP, stockHiddenDPP, removed} {
		seedDPPWithHeader(t, endpoint, id, exactStockSharedProduct, content)
	}
	deleted := testenv.DoHTTP(t, http.MethodDelete, endpoint+"/v1/dpps/"+url.PathEscape(removed), nil, nil)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	seedDPPWithHeader(t, endpoint, exactStockAliasID, exactStockAliasProduct, content)
	query, args, err := dialect.Update("aas").Set(goqu.Record{"aas_id": exactStockAliasID + "/owner"}).
		Where(goqu.C("aas_id").Eq(exactStockAliasID)).Prepared(true).ToSQL()
	require.NoError(t, err)
	result, err := fixture.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, changed)
}

func seedProductScopeGrants(t *testing.T, same, other *sql.DB, issuer string) {
	t.Helper()
	var shell string
	require.NoError(t, readRow(t, same, dialect.From("aas").Where(goqu.C("aas_id").Eq(stockVisibleDPP)).Select("auth_uuid"), &shell))
	query, args, err := dialect.From("submodel").Where(goqu.C("submodel_identifier").Like(stockVisibleDPP+"/submodels/%")).
		Select("auth_uuid", "submodel_identifier").Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := same.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var members []string
	var metadata string
	for rows.Next() {
		var id, identifier string
		require.NoError(t, rows.Scan(&id, &identifier))
		if identifier == stockVisibleDPP+"/submodels/DppMetadata" {
			metadata = id
		}
		members = append(members, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, members, 3)
	require.NotEmpty(t, metadata)
	assignCurrentMemberGrant(t, same, issuer, "productAll", "aas:"+shell)
	for _, member := range members {
		assignCurrentMemberGrant(t, same, issuer, "productAll", "submodel:"+member)
	}
	assignCurrentMemberGrant(t, same, issuer, "productMetadata", "submodel:"+metadata)
	if other != nil {
		assignCurrentMemberGrant(t, other, issuer, "productPeerOwner", "aas:"+shell)
		assignCurrentMemberGrant(t, same, issuer, "productPeerContent", "aas:"+shell)
		assignCurrentMemberGrant(t, same, issuer, "productPeerContent", "submodel:"+metadata)
		for _, member := range members {
			assignCurrentMemberGrant(t, other, issuer, "productPeerOwner", "submodel:"+member)
			if member != metadata {
				assignCurrentMemberGrant(t, other, issuer, "productPeerContent", "submodel:"+member)
			}
		}
	}
}

func stockProductPath(product, representation string) string {
	return "/v1/dppsByProductId/" + url.PathEscape(product) + "?representation=" + representation
}

func verifyPublicStockProducts(t *testing.T, ref, guard string, token dppToken) {
	t.Helper()
	for _, tc := range []struct{ actor, product, passport string }{
		{"martin", exactStockSharedProduct, stockVisibleDPP},
		{"productAll", exactStockSharedProduct, stockVisibleDPP},
		{"viewer", exactStockAliasProduct, exactStockAliasID},
	} {
		for _, representation := range []string{"compressed", "full"} {
			t.Run(tc.actor+"/"+representation, func(t *testing.T) {
				path := stockProductPath(tc.product, representation)
				headers := dppHeaders(token, tc.actor)
				headers["If-None-Match"] = "*"
				previous := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
				current := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
				require.Equal(t, http.StatusOK, previous.Status, string(previous.Body))
				require.Equal(t, http.StatusOK, current.Status, string(current.Body))
				require.Equal(t, previous.Body, current.Body)
				require.Contains(t, string(current.Body), tc.passport)
				require.Contains(t, string(current.Body), "https://example.test/manual.pdf")
				require.Empty(t, previous.Header.Get("ETag"))
				require.Empty(t, current.Header.Get("ETag"))
			})
		}
	}
	for _, endpoint := range []string{ref, guard} {
		response := testenv.DoHTTP(t, http.MethodGet, endpoint+stockProductPath(exactStockSharedProduct, "compressed"), nil, dppHeaders(token, "viewer"))
		require.Equal(t, http.StatusConflict, response.Status, string(response.Body))
		require.Contains(t, string(response.Body), "DPP-READBYPRODUCT-AMBIGUOUS")
		require.Empty(t, response.Header.Get("ETag"))
	}
}

func verifyStockProductScopes(t *testing.T, guard string, token dppToken) {
	t.Helper()
	for _, tc := range []struct {
		actor  string
		status int
	}{
		{"productMetadata", http.StatusNotFound}, {"productPeerOwner", http.StatusForbidden}, {"productPeerContent", http.StatusNotFound},
	} {
		response := testenv.DoHTTP(t, http.MethodGet, guard+stockProductPath(exactStockSharedProduct, "compressed"), nil, dppHeaders(token, tc.actor))
		require.Equal(t, tc.status, response.Status, string(response.Body))
		require.NotContains(t, string(response.Body), "https://example.test/manual.pdf")
		require.Empty(t, response.Header.Get("ETag"))
	}
}

func verifyHiddenStockProduct(t *testing.T, legacy, candidate *scopeFixture, ref, guard string, token dppToken) {
	t.Helper()
	for _, f := range []*scopeFixture{legacy, candidate} {
		shell := dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(stockHiddenDPP))
		query, args, err := dialect.Update("asset_information").Set(goqu.Record{"global_asset_id": exactStockHiddenProduct}).
			Where(goqu.C("asset_information_id").Eq(shell)).Prepared(true).ToSQL()
		require.NoError(t, err)
		result, err := f.db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
		changed, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, changed)
	}
	headers := dppHeaders(token, "martin")
	for _, product := range []string{exactStockHiddenProduct, "urn:pilot:unassigned-product"} {
		for _, endpoint := range []string{ref, guard} {
			response := testenv.DoHTTP(t, http.MethodGet, endpoint+stockProductPath(product, "compressed"), nil, headers)
			require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
			require.Contains(t, string(response.Body), "DPP-READBYPRODUCT-NOTFOUND")
			require.NotContains(t, string(response.Body), stockHiddenDPP)
			require.Empty(t, response.Header.Get("ETag"))
		}
	}
}

func TestTypedDPPProductReadUsesOnlyTheBoundProductRoute(t *testing.T) {
	const policy = `{"AllAccessPermissionRules":{"rules":[
		{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByProductId/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"productOnly"}]}},
		{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dpps/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"passportOnly"}]}}
	]}}`
	f := newFixture(t)
	t.Run("seed", func(t *testing.T) {
		seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
			"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String(),
		})
		var content map[string]any
		require.NoError(t, json.Unmarshal([]byte(exactStockProductPayload), &content))
		seedDPPWithHeader(t, seed, exactStockAliasID, exactStockAliasProduct, content)
	})
	issuer, token := recorderTestIdentity(t)
	dir := t.TempDir()
	file := privateFile(t, dir, "route-authority.json", []byte(policy))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := migrateDPPHistoryReader(t, f, file)
	env := dppProcessEnvironment(t, dir, file, issuer, false)
	endpoint := startRestrictedDPPAt(t, f, dir, env, key, policyProcessDSN(f, f.protected))
	product := endpoint + stockProductPath(exactStockAliasProduct, "full")
	passport := endpoint + "/v1/dpps/" + url.PathEscape(exactStockAliasID)
	for _, tc := range []struct {
		actor, path string
		status      int
	}{
		{"productOnly", product, http.StatusOK}, {"productOnly", passport, http.StatusForbidden},
		{"passportOnly", product, http.StatusForbidden}, {"passportOnly", passport, http.StatusOK},
	} {
		response := testenv.DoHTTP(t, http.MethodGet, tc.path, nil, dppHeaders(token, tc.actor))
		require.Equal(t, tc.status, response.Status, string(response.Body))
		if tc.status == http.StatusOK {
			require.Contains(t, string(response.Body), exactStockAliasID)
			require.Contains(t, string(response.Body), "https://example.test/manual.pdf")
		}
	}
}
