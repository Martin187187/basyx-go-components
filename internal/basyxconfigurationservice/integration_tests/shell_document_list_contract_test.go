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

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const shellDocumentCollection = "/shells"

func shellDocumentListRules() []any {
	var rules []any
	for _, list := range shellListRules() {
		if _, named := list["OBJECTS"].([]map[string]string); !named {
			list["OBJECTS"] = []map[string]string{{"ROUTE": shellDocumentCollection}}
		}
		rules = append(rules, list)
	}
	list := "$aas#assetInformation.specificAssetIds[]"
	refs := "$aas#submodels[]"
	return append(rules,
		documentListRule("collectionNestedAsset", list), documentListRule("collectionNestedAsset", list+".externalSubjectId"),
		documentListRule("collectionNestedReferences", refs), documentListRule("collectionNestedReferences", refs+".keys[]"),
		documentListRule("collectionMasked", list, "$aas#idShort", "$aas#assetInformation.globalAssetId"),
		documentListRule("collectionFull"),
		elementReadTestRule("readShellDocument", fullShellPath(fullShellID)),
	)
}

func documentListRule(actor string, masks ...string) map[string]any {
	part := elementReadTestRule(actor, shellDocumentCollection, masks...)
	part["FORMULA"] = map[string]any{"$and": []any{part["FORMULA"], queryFieldEquals("$aas#id", fullShellID)}}
	return part
}

func TestProtectedShellDocumentList(t *testing.T) {
	fixture, home, issuer, standalone, environment, _ := directCreateProcesses(t, "aasrepositoryservice", shellDocumentListRules())
	storeShellIdentifierModels(t, fixture)
	for _, api := range []environmentReadClient{standalone, environment} {
		checkShellDocumentCollection(t, api, true)
	}
	storeFullShell(t, fixture)
	peer := fixture.service(t, fixture.beta, "beta")
	g := linkedResourceGrant(t, fixture, rebac.TypeAAS, fullShellID, issuer, "scopedFullPage")
	require.True(t, insertGrant(t, peer, g))
	for _, api := range []environmentReadClient{standalone, environment} {
		result := shellDocumentCollectionResult(t, api, "scopedFullPage", shellDocumentCollection)
		require.Empty(t, result.Result)
	}
	require.True(t, insertGrant(t, home, g))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkShellDocumentNestedRule(t, api)
		checkFullShellCollectionRepresentation(t, api)
		result := shellDocumentCollectionResult(t, api, "scopedFullPage", shellDocumentCollection)
		require.Len(t, result.Result, 1)
		require.Equal(t, fullShellID, result.Result[0]["id"])
	}
}

func TestOrdinaryShellDocumentList(t *testing.T) {
	f := newFixture(t)
	storeShellIdentifierModels(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	rules, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": shellDocumentListRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	options := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=ordinary-shell-document-page", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", rules), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + f.url.String()}
	clients := make([]environmentReadClient, 0, 2)
	for _, name := range []string{"aasrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, name), options), issue: issue}
		checkShellDocumentCollection(t, api, false)
		clients = append(clients, api)
	}
	storeFullShell(t, f)
	for _, api := range clients {
		checkFullShellCollectionRepresentation(t, api)
	}
}

func checkShellDocumentCollection(t *testing.T, api environmentReadClient, guarded bool) {
	t.Helper()
	for _, c := range shellListCases(guarded) {
		result := shellDocumentCollectionResult(t, api, c.actor, shellDocumentCollection+"?limit=2&"+c.filters.Encode())
		ids := make([]string, 0, len(result.Result))
		for _, doc := range result.Result {
			require.Equal(t, "AssetAdministrationShell", doc["modelType"], c.label)
			require.Contains(t, doc, "assetInformation", c.label)
			ids = append(ids, doc["id"].(string))
		}
		require.Equal(t, c.ids, ids, c.label)
		expected := ""
		if c.next != "" {
			expected = common.EncodeString(c.next)
		}
		require.Equal(t, expected, result.PagingMetadata.Cursor, c.label)
	}
	if !guarded {
		page := shellDocumentCollectionResult(t, api, "shellTwins", shellDocumentCollection+"?cursor="+common.EncodeString(shellQueryIDs[2]))
		require.Len(t, page.Result, 1)
		require.Equal(t, shellQueryIDs[3], page.Result[0]["id"])
	}
	for _, query := range []string{"?cursor=not+base64", "?limit=-1", "?assetIds=not+base64"} {
		res := api.request(t, "publicShellPage", http.MethodGet, shellDocumentCollection+query, nil, "")
		require.Equal(t, http.StatusBadRequest, res.Status, string(res.Body))
	}
}

type shellDocumentListWire struct {
	Result         []map[string]any `json:"result"`
	PagingMetadata struct {
		Cursor string `json:"cursor"`
	} `json:"paging_metadata"`
}

func shellDocumentCollectionResult(t *testing.T, api environmentReadClient, actor, path string) shellDocumentListWire {
	t.Helper()
	res := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	var result shellDocumentListWire
	require.NoError(t, json.Unmarshal(res.Body, &result))
	require.NotNil(t, result.Result)
	return result
}

func checkShellDocumentNestedRule(t *testing.T, api environmentReadClient) {
	t.Helper()
	refs := shellDocumentCollectionResult(t, api, "collectionNestedReferences", shellDocumentCollection)
	require.Len(t, refs.Result, 1)
	require.Equal(t, fullShellID, refs.Result[0]["id"])
	require.NotContains(t, refs.Result[0], "submodels")
	page := shellDocumentCollectionResult(t, api, "collectionNestedAsset", shellDocumentCollection)
	require.Len(t, page.Result, 1)
	doc := page.Result[0]
	asset := doc["assetInformation"].(map[string]any)
	items := asset["specificAssetIds"].([]any)
	require.Len(t, items, 1)
	require.NotContains(t, items[0], "externalSubjectId")
	filters := []url.Values{
		{"idShort": {"FullDocument"}}, {"assetIds": {encodedDocumentAsset(t, "globalAssetId", "urn:fixture:shell-document:asset")}},
		{"assetIds": {encodedDocumentAsset(t, "batch", "PrivateLine")}},
	}
	masked := shellDocumentCollectionResult(t, api, "collectionMasked", shellDocumentCollection)
	require.Len(t, masked.Result, 1)
	for _, filter := range filters {
		got := shellDocumentCollectionResult(t, api, "collectionMasked", shellDocumentCollection+"?"+filter.Encode())
		require.Empty(t, got.Result)
	}
}

func encodedDocumentAsset(t *testing.T, name, value string) string {
	t.Helper()
	bytes, err := json.Marshal(map[string]string{"name": name, "value": value})
	require.NoError(t, err)
	return common.EncodeString(string(bytes))
}

func checkFullShellCollectionRepresentation(t *testing.T, api environmentReadClient) {
	t.Helper()
	res := api.request(t, "collectionFull", http.MethodGet, shellDocumentCollection, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	byID := api.request(t, "readShellDocument", http.MethodGet, fullShellPath(fullShellID), nil, "")
	require.Equal(t, http.StatusOK, byID.Status, string(byID.Body))
	require.NotEmpty(t, byID.Header.Get("ETag"))
	type page struct {
		PagingMetadata map[string]any    `json:"paging_metadata"`
		Result         []json.RawMessage `json:"result"`
	}
	var result page
	require.NoError(t, json.Unmarshal(res.Body, &result))
	require.Empty(t, result.PagingMetadata)
	require.Len(t, result.Result, 1)
	require.Equal(t, string(byID.Body), string(result.Result[0])+"\n")
}
