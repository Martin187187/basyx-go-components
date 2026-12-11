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
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func finiteFullShellQueryRules() []any {
	rules := make([]any, 0)
	for _, rule := range shellIdentifierRules() {
		rules = append(rules, rule)
	}
	specs := "$aas#assetInformation.specificAssetIds[]"
	refs := "$aas#submodels[]"
	return append(rules, elementReadTestRule("readFullQueryPoint", fullShellPath(fullShellID)),
		elementReadTestRule("queryHiddenShort", shellQueryRoute, "$aas#idShort"),
		elementReadTestRule("queryNestedShellAsset", shellQueryRoute, specs),
		elementReadTestRule("queryNestedShellAsset", shellQueryRoute, specs+".externalSubjectId"),
		elementReadTestRule("queryNestedShellRefs", shellQueryRoute, refs),
		elementReadTestRule("queryNestedShellRefs", shellQueryRoute, refs+".keys[]"),
	)
}

func TestProtectedFiniteFullShellQuery(t *testing.T) {
	f, home, issuer, repository, environment, _ := directCreateProcesses(t, "aasrepositoryservice", finiteFullShellQueryRules())
	storeShellIdentifierModels(t, f)
	storeFullShell(t, f)
	for _, api := range []environmentReadClient{repository, environment} {
		checkFiniteFullShellQuery(t, api)
		checkFullShellQueryMasks(t, api)
	}
	checkFullShellQueryScope(t, f, home, issuer, repository, environment)
	checkHeldFullShellQueryShapes(t, repository, http.StatusBadRequest)
	checkHeldFullShellQueryShapes(t, environment, http.StatusServiceUnavailable)
}

func TestOrdinaryFiniteFullShellQuery(t *testing.T) {
	f := newFixture(t)
	storeShellIdentifierModels(t, f)
	storeFullShell(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	rules, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": finiteFullShellQueryRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	options := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=ordinary-shell-full-query", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", rules), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + f.url.String()}
	for _, name := range []string{"aasrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, name), options), issue: issue}
		checkFiniteFullShellQuery(t, api)
	}
}

func shellFullQueryBody(t *testing.T, ids []string, name string) []byte {
	t.Helper()
	if ids == nil {
		body, err := json.Marshal(map[string]any{"$condition": queryFieldEquals("$aas#idShort", name)})
		require.NoError(t, err)
		return body
	}
	var query map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(shellQueryBody(t, ids, name)), &query))
	delete(query, "$select")
	body, err := json.Marshal(query)
	require.NoError(t, err)
	return body
}

type finiteShellQueryWire struct {
	Result         []json.RawMessage `json:"result"`
	PagingMetadata map[string]string `json:"paging_metadata"`
}

func queryFullShells(t *testing.T, api environmentReadClient, actor string, body []byte, filters url.Values) finiteShellQueryWire {
	t.Helper()
	res := api.request(t, actor, http.MethodPost, shellQueryRoute+"?"+filters.Encode(), body, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	var page finiteShellQueryWire
	require.NoError(t, json.Unmarshal(res.Body, &page))
	require.NotNil(t, page.Result)
	return page
}

func queryShellDocuments(t *testing.T, page finiteShellQueryWire, next string, ids ...string) []map[string]any {
	t.Helper()
	require.Len(t, page.Result, len(ids))
	metadata := map[string]string{}
	if next != "" {
		metadata["cursor"] = common.EncodeString(next)
	}
	require.Equal(t, metadata, page.PagingMetadata)
	documents := make([]map[string]any, 0, len(page.Result))
	gotIDs := make([]string, 0, len(page.Result))
	for _, raw := range page.Result {
		var document map[string]any
		require.NoError(t, json.Unmarshal(raw, &document))
		id, ok := document["id"].(string)
		require.True(t, ok, document)
		gotIDs = append(gotIDs, id)
		require.Equal(t, "AssetAdministrationShell", document["modelType"])
		documentAsset := document["assetInformation"]
		require.NotNil(t, documentAsset)
		documents = append(documents, document)
	}
	require.True(t, slices.Equal(ids, gotIDs), "expected %v, got %v", ids, gotIDs)
	return documents
}

func checkFiniteFullShellQuery(t *testing.T, api environmentReadClient) {
	t.Helper()
	a, b, c, d := shellQueryIDs[0], shellQueryIDs[1], shellQueryIDs[2], shellQueryIDs[3]
	const reader = "publicShellPage"
	body := shellFullQueryBody(t, []string{d, a, a, "urn:fixture:query-shell-absent"}, "")
	queryShellDocuments(t, queryFullShells(t, api, reader, body, url.Values{"limit": {"1"}}), d, a)
	queryShellDocuments(t, queryFullShells(t, api, reader, body, url.Values{"cursor": {common.EncodeString(c)}}), "", d)
	queryShellDocuments(t, queryFullShells(t, api, reader, shellFullQueryBody(t, nil, "Twin"), nil), "", b, d)
	and := shellFullQueryBody(t, []string{a, d}, "Twin")
	queryShellDocuments(t, queryFullShells(t, api, reader, and, nil), "", d)
	full := queryFullShells(t, api, reader, shellFullQueryBody(t, []string{fullShellID}, ""), nil)
	queryShellDocuments(t, full, "", fullShellID)
	point := api.request(t, "readFullQueryPoint", http.MethodGet, fullShellPath(fullShellID), nil, "")
	require.Equal(t, http.StatusOK, point.Status, string(point.Body))
	require.NotEmpty(t, point.Header.Get("ETag"))
	require.Equal(t, strings.TrimSuffix(string(point.Body), "\n"), string(full.Result[0]))
}

func checkFullShellQueryMasks(t *testing.T, api environmentReadClient) {
	t.Helper()
	body := shellFullQueryBody(t, []string{fullShellID}, "")
	assets := queryShellDocuments(t, queryFullShells(t, api, "queryNestedShellAsset", body, nil), "", fullShellID)
	information := assets[0]["assetInformation"].(map[string]any)
	specific := information["specificAssetIds"].([]any)
	require.Len(t, specific, 1)
	require.NotContains(t, specific[0], "externalSubjectId")
	refs := queryShellDocuments(t, queryFullShells(t, api, "queryNestedShellRefs", body, nil), "", fullShellID)
	require.NotContains(t, refs[0], "submodels")

	a := shellQueryIDs[0]
	hidden := queryFullShells(t, api, "queryHiddenShort", shellFullQueryBody(t, []string{a}, ""), nil)
	require.NotContains(t, queryShellDocuments(t, hidden, "", a)[0], "idShort")
	queryShellDocuments(t, queryFullShells(t, api, "queryHiddenShort", shellFullQueryBody(t, nil, "Single"), nil), "")
	for _, actor := range []string{"publicShellPage", "queryHiddenShort"} {
		idPage := api.request(t, actor, http.MethodPost, shellQueryRoute, []byte(shellQueryBody(t, []string{a}, "")), "")
		assertIdentifierResponse(t, idPage.Status, idPage.Body, []string{a}, "")
	}
	exactShort := []byte(`{"$condition":{"$eq":[{"$field":"$aas#idShort"},{"$strVal":"Single"}]}}`)
	unsupportedIDProjection := []byte(`{"$select":"id",` + string(exactShort[1:]))
	rejected := api.request(t, "publicShellPage", http.MethodPost, shellQueryRoute, unsupportedIDProjection, "")
	require.Equal(t, http.StatusServiceUnavailable, rejected.Status, string(rejected.Body))

	hiddenSelector := api.request(t, "queryHiddenShort", http.MethodPost, shellQueryRoute, []byte(shellQueryBody(t, []string{a}, "Single")), "")
	assertIdentifierResponse(t, hiddenSelector.Status, hiddenSelector.Body, []string{}, "")
	checkFullShellQueryHiddenAnchors(t, api)
}

func checkFullShellQueryHiddenAnchors(t *testing.T, api environmentReadClient) {
	t.Helper()
	body := shellFullQueryBody(t, shellQueryIDs, "")
	path := shellQueryRoute + "?cursor="
	hidden := api.request(t, "shellTwins", http.MethodPost, path+common.EncodeString(shellQueryIDs[2]), body, "")
	missing := api.request(t, "shellTwins", http.MethodPost, path+common.EncodeString("urn:missing:shell-full-query-anchor"), body, "")
	require.Equal(t, http.StatusOK, hidden.Status, string(hidden.Body))
	require.Equal(t, http.StatusOK, missing.Status, string(missing.Body))
	require.Empty(t, hidden.Header.Get("ETag"))
	require.Empty(t, missing.Header.Get("ETag"))
	require.Equal(t, missing.Body, hidden.Body)
	require.JSONEq(t, `{"paging_metadata":{},"result":[]}`, string(hidden.Body))
}

func checkFullShellQueryScope(t *testing.T, f *scopeFixture, home *sql.DB, issuer string, apis ...environmentReadClient) {
	t.Helper()
	const actor = "queryScopedShellViewer"
	grant := linkedResourceGrant(t, f, rebac.TypeAAS, fullShellID, issuer, actor)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	body := shellFullQueryBody(t, []string{fullShellID}, "")
	for _, api := range apis {
		queryShellDocuments(t, queryFullShells(t, api, actor, body, nil), "")
		queryShellDocuments(t, queryFullShells(t, api, "readFullQueryPoint", body, nil), "")
	}
	require.True(t, insertGrant(t, home, grant))
	for _, api := range apis {
		page := queryFullShells(t, api, actor, body, nil)
		queryShellDocuments(t, page, "", fullShellID)
		point := api.request(t, "readFullQueryPoint", http.MethodGet, fullShellPath(fullShellID), nil, "")
		require.Equal(t, http.StatusOK, point.Status, string(point.Body))
		require.Equal(t, strings.TrimSuffix(string(point.Body), "\n"), string(page.Result[0]))
	}
}

func checkHeldFullShellQueryShapes(t *testing.T, api environmentReadClient, hierarchyStatus int) {
	t.Helper()
	invalid := api.request(t, "publicShellPage", http.MethodPost, shellQueryRoute, []byte(`{}`), "")
	require.Equal(t, http.StatusBadRequest, invalid.Status, string(invalid.Body))
	for _, body := range []string{
		`{"$condition":{"$boolean":true}}`,
		`{"$condition":{"$ne":[{"$field":"$aas#idShort"},{"$strVal":"Single"}]}}`,
		`{"$condition":{"$eq":[{"$field":"$aas#id"},{"$strVal":"urn:public:shell:A"}]},"$filters":[{"$fragment":"$aas#idShort","$condition":{"$boolean":false}}]}`,
	} {
		response := api.request(t, "publicShellPage", http.MethodPost, shellQueryRoute, []byte(body), "")
		require.Equal(t, http.StatusServiceUnavailable, response.Status, string(response.Body))
	}
	hierarchy := []byte(`{"$condition":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"CarbonFootprint"}]}}`)
	response := api.request(t, "publicShellPage", http.MethodPost, shellQueryRoute, hierarchy, "")
	require.Equal(t, hierarchyStatus, response.Status, string(response.Body))
}
