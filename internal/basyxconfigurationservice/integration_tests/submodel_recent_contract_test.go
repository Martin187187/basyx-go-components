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
	"net/url"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const submodelRecentPrefix = "urn:fixture:submodel-recent:"
const submodelRecentRoute = auth.SubmodelRecentChangesPattern

func submodelRecentRule(actor, field, value string, masks ...string) map[string]any {
	rule := elementReadTestRule(actor, submodelRecentRoute, masks...)
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(field, value)}}
	return rule
}

func submodelRecentRules() []any {
	match := submodelRecentRule("recentSupplementMatch", "$sm#id", submodelRecentPrefix+"D")
	condition := queryFieldEquals("$sm#supplementalSemanticIds[].keys[].value", "urn:test:extra:1")
	match["FILTERLIST"] = []map[string]any{
		{"FRAGMENT": "$sm#supplementalSemanticIds[]", "MATCH": true, "CONDITION": condition},
		{"FRAGMENT": "$sm#supplementalSemanticIds[].keys[]", "MATCH": true, "CONDITION": condition},
	}
	return []any{match,
		submodelRecentRule("recentReader", "$sm#idShort", "Scheduled"),
		submodelRecentRule("recentMasks", "$sm#id", submodelRecentPrefix+"D", "$sm#semanticId"),
		submodelRecentRule("recentMasks", "$sm#id", submodelRecentPrefix+"D", "$sm#semanticId.keys[0]", "$sm#supplementalSemanticIds[]"),
		submodelRecentRule("recentSplitSelector", "$sm#id", submodelRecentPrefix+"D", "$sm#idShort"),
		submodelRecentRule("recentSplitSelector", "$sm#id", submodelRecentPrefix+"D", "$sm#semanticId", "$sm#supplementalSemanticIds[]"),
		submodelRecentRule("recentNoSupplement", "$sm#id", submodelRecentPrefix+"D", "$sm#supplementalSemanticIds[]"),
		recentRootSemanticRule("D", "Field"),
		recentRootSemanticRule("E", "NotAnOwnedKey"),
	}
}

func recentRootSemanticRule(suffix, key string) map[string]any {
	rule := submodelRecentRule("recentDynamic", "$sm#id", submodelRecentPrefix+suffix)
	rule["FILTERLIST"] = []map[string]any{
		{"FRAGMENT": "$sm#semanticId", "CONDITION": queryFieldEquals("$sm#semanticId.keys[].value", key)},
		{"FRAGMENT": "$sme.Confidential", "CONDITION": map[string]bool{"$boolean": false}},
	}
	return rule
}

func TestProtectedSubmodelRecentChanges(t *testing.T) {
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", submodelRecentRules())
	storeSubmodelRecentFixtures(t, f)
	for _, actor := range []string{"recentReader", "recentRelationshipOnly"} {
		relation := linkedResourceGrant(t, f, rebac.TypeSubmodel, submodelRecentPrefix+"B", issuer, actor)
		require.True(t, insertGrant(t, home, relation))
	}
	for _, api := range []environmentReadClient{standalone, environment} {
		checkSubmodelRecentCompatibility(t, api)
		checkProtectedRecentMasks(t, api)
		checkProtectedRecentSupplementalMatch(t, api)
		checkRecentDynamicSemanticSelector(t, api)
		for _, suffix := range []string{"B", "missing"} {
			page := readSubmodelRecentPage(t, api, "recentReader", url.Values{"cursor": {common.EncodeString(submodelRecentPrefix + suffix)}})
			require.Empty(t, page.Result)
			require.Empty(t, page.Metadata)
		}
		require.Equal(t, http.StatusForbidden, api.request(t, "recentRelationshipOnly", http.MethodGet, submodelRecentRoute, nil, "").Status)
	}
}

func checkRecentDynamicSemanticSelector(t *testing.T, api environmentReadClient) {
	t.Helper()
	page := readSubmodelRecentPage(t, api, "recentDynamic", nil)
	require.Len(t, page.Result, 2)
	primary := metadataFixture(t, "fixture")["semanticId"].(map[string]any)
	require.Equal(t, primary, page.Result[0]["semanticId"])
	require.NotContains(t, page.Result[1], "semanticId")
	page = readSubmodelRecentPage(t, api, "recentDynamic", url.Values{"semanticId": {encodedReferenceParameter(t, primary)}})
	require.Len(t, page.Result, 1)
	require.Equal(t, submodelRecentPrefix+"D", page.Result[0]["id"])
	require.Empty(t, page.Metadata)
}

func TestOrdinarySubmodelRecentChanges(t *testing.T) {
	f := newFixture(t)
	storeSubmodelRecentFixtures(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": submodelRecentRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=submodel-recent-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	for _, name := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		checkSubmodelRecentCompatibility(t, environmentReadClient{base: startPolicyService(t, processBinary(t, name), env), issue: issue})
	}
}

func storeSubmodelRecentFixtures(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, item := range []struct{ suffix, name, created, updated string }{
		{"A", "Scheduled", "", ""},
		{"B", "Other", "2033-01-02T10:00:00Z", "2033-02-04T10:00:00Z"},
		{"C", "Scheduled", "2031-01-02T10:00:00Z", ""},
		{"D", "Scheduled", "2024-01-02T10:00:00Z", "2030-01-01T10:00:00.000000000+0000"},
		{"E", "Scheduled", "2032-01-02T10:00:00Z", "2032-02-04T10:00:00Z"},
	} {
		doc := metadataFixture(t, submodelRecentPrefix+item.suffix)
		doc["idShort"] = item.name
		admin := doc["administration"].(map[string]any)
		if item.created != "" {
			admin["createdAt"] = item.created
		}
		if item.updated != "" {
			admin["updatedAt"] = item.updated
		}
		model, err := jsonization.SubmodelFromJsonable(doc)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
}

type submodelRecentPage struct {
	Result   []map[string]any  `json:"result"`
	Metadata map[string]string `json:"paging_metadata"`
}

func readSubmodelRecentPage(t *testing.T, api environmentReadClient, actor string, values url.Values) submodelRecentPage {
	t.Helper()
	path := submodelRecentRoute + "?" + values.Encode()
	response := api.request(t, actor, http.MethodGet, path, nil, `"ignored-list-validator"`)
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	require.Empty(t, response.Header.Get("ETag"))
	var page submodelRecentPage
	require.NoError(t, json.Unmarshal(response.Body, &page))
	require.NotNil(t, page.Result)
	return page
}

func checkSubmodelRecentCompatibility(t *testing.T, api environmentReadClient) {
	t.Helper()
	cutoff := url.Values{"createdFrom": {"2031-01-01T00:00:00Z"}, "updatedFrom": {"2030-01-01T10:00:00Z"}}
	page := readSubmodelRecentPage(t, api, "recentReader", url.Values{"limit": {"2"}})
	require.Empty(t, page.Result)
	require.Equal(t, common.EncodeString(submodelRecentPrefix+"D"), page.Metadata["cursor"])
	checkRecentSubmodelRows(t, api, cutoff)
	checkRecentSubmodelCutoffRounding(t, api)
	cutoff.Set("cursor", common.EncodeString(submodelRecentPrefix+"A"))
	cutoff.Set("limit", "1")
	page = readSubmodelRecentPage(t, api, "recentReader", cutoff)
	require.Empty(t, page.Result)
	require.Equal(t, common.EncodeString(submodelRecentPrefix+"D"), page.Metadata["cursor"])
	cutoff.Set("cursor", common.EncodeString(submodelRecentPrefix+"D"))
	page = readSubmodelRecentPage(t, api, "recentReader", cutoff)
	require.Len(t, page.Result, 1)
	require.Equal(t, submodelRecentPrefix+"D", page.Result[0]["id"])
	require.Equal(t, common.EncodeString(submodelRecentPrefix+"E"), page.Metadata["cursor"])
}

func checkRecentSubmodelCutoffRounding(t *testing.T, api environmentReadClient) {
	t.Helper()
	for _, tc := range []struct {
		value string
		ids   []string
	}{
		{"2030-01-01T10:00:00.000000499Z", []string{submodelRecentPrefix + "D", submodelRecentPrefix + "E"}},
		{"2030-01-01T10:00:00.000000500Z", []string{submodelRecentPrefix + "D", submodelRecentPrefix + "E"}},
		{"2030-01-01T10:00:00.000000999Z", []string{submodelRecentPrefix + "E"}},
		{"2030-01-01T11:00:00.000000999+01:00", []string{submodelRecentPrefix + "E"}},
	} {
		page := readSubmodelRecentPage(t, api, "recentReader", url.Values{"updatedFrom": {tc.value}})
		ids := make([]string, 0, len(page.Result))
		for _, row := range page.Result {
			id, ok := row["id"].(string)
			require.True(t, ok)
			ids = append(ids, id)
		}
		require.Equal(t, tc.ids, ids, tc.value)
		require.Empty(t, page.Metadata)
	}
}

func checkRecentSubmodelRows(t *testing.T, api environmentReadClient, cutoff url.Values) {
	t.Helper()
	doc := metadataFixture(t, "fixture")
	cutoff.Set("idShort", "Scheduled")
	cutoff.Set("semanticId", encodedReferenceParameter(t, doc["semanticId"].(map[string]any)))
	page := readSubmodelRecentPage(t, api, "recentReader", cutoff)
	require.Empty(t, page.Metadata)
	require.Len(t, page.Result, 2)
	require.Equal(t, map[string]any{
		"id": submodelRecentPrefix + "D", "createdAt": "2024-01-02T10:00:00Z", "updatedAt": "2030-01-01T10:00:00.000000000+0000",
		"semanticId": doc["semanticId"], "supplementalSemanticIds": doc["supplementalSemanticIds"],
	}, page.Result[0])
	require.Equal(t, submodelRecentPrefix+"E", page.Result[1]["id"])
	cutoff.Set("semanticId", encodedReferenceParameter(t, singlePageReference("urn:test:extra:2")))
	require.Equal(t, page, readSubmodelRecentPage(t, api, "recentReader", cutoff))
	require.Equal(t, http.StatusBadRequest, api.request(t, "recentReader", http.MethodGet,
		submodelRecentRoute+"?updatedFrom=invalid", nil, "").Status)
}

func checkProtectedRecentMasks(t *testing.T, api environmentReadClient) {
	t.Helper()
	page := readSubmodelRecentPage(t, api, "recentMasks", nil)
	require.Len(t, page.Result, 1)
	row := page.Result[0]
	require.Equal(t, submodelRecentPrefix+"D", row["id"])
	primary, err := json.Marshal(row["semanticId"])
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Property","value":"Field"}],"referredSemanticId":{"type":"ModelReference","keys":[{"type":"Property","value":"Field"}],"referredSemanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:test:payload:only"}]}}}`, string(primary))
	require.Equal(t, metadataFixture(t, "fixture")["supplementalSemanticIds"], row["supplementalSemanticIds"])
	complete := metadataFixture(t, "fixture")["semanticId"].(map[string]any)
	require.Empty(t, readSubmodelRecentPage(t, api, "recentMasks", url.Values{"semanticId": {encodedReferenceParameter(t, complete)}}).Result)
	selectors := url.Values{"idShort": {"Scheduled"}, "semanticId": {encodedReferenceParameter(t, complete)}}
	require.Empty(t, readSubmodelRecentPage(t, api, "recentSplitSelector", selectors).Result)
	selectors.Del("idShort")
	require.Len(t, readSubmodelRecentPage(t, api, "recentSplitSelector", selectors).Result, 1)
	page = readSubmodelRecentPage(t, api, "recentNoSupplement", nil)
	require.Len(t, page.Result, 1)
	require.NotContains(t, page.Result[0], "supplementalSemanticIds")
	selectors.Set("semanticId", encodedReferenceParameter(t, singlePageReference("urn:test:extra:2")))
	require.Empty(t, readSubmodelRecentPage(t, api, "recentNoSupplement", selectors).Result)
}

func checkProtectedRecentSupplementalMatch(t *testing.T, api environmentReadClient) {
	t.Helper()
	visible := singlePageReference("urn:test:extra:1")
	page := readSubmodelRecentPage(t, api, "recentSupplementMatch", url.Values{
		"semanticId": {encodedReferenceParameter(t, visible)},
	})
	require.Len(t, page.Result, 1)
	supplemental, err := json.Marshal(page.Result[0]["supplementalSemanticIds"])
	require.NoError(t, err)
	require.NotContains(t, string(supplemental), "urn:test:extra:2")
	require.Contains(t, string(supplemental), "urn:test:extra:1")
	hidden := singlePageReference("urn:test:extra:2")
	page = readSubmodelRecentPage(t, api, "recentSupplementMatch", url.Values{
		"semanticId": {encodedReferenceParameter(t, hidden)},
	})
	require.Empty(t, page.Result)
}
