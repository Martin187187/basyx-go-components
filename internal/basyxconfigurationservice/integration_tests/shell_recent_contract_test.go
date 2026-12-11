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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const shellRecentAssetID = "urn:zz:fixture:shell-recent-asset"
const shellRecentGlobalID = "urn:fixture:recent-asset"

func shellRecentRules() []any {
	rule := func(actor, id string, masks ...string) map[string]any {
		p := elementReadTestRule(actor, auth.ShellRecentChangesPattern, masks...)
		if id != "" {
			p["FORMULA"] = map[string]any{"$and": []any{p["FORMULA"], queryFieldEquals("$aas#id", id)}}
		}
		return p
	}
	list := "$aas#assetInformation.specificAssetIds[]"
	return []any{
		rule("shellRecent", ""), rule("shellRecentMasked", "", "$aas#assetInformation.globalAssetId"),
		rule("shellRecentOne", shellQueryIDs[1]),
		rule("shellRecentNested", shellRecentAssetID, list),
		rule("shellRecentNested", shellRecentAssetID, list+".externalSubjectId"),
		rule("shellRecentAsset", shellRecentAssetID),
	}
}

func TestProtectedShellRecentChangesOnOrdinaryServices(t *testing.T) {
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "aasrepositoryservice", shellRecentRules())
	storeShellIdentifierModels(t, f)
	storeFullShell(t, f)
	storeShellRecentAsset(t, f)
	relation := linkedResourceGrant(t, f, rebac.TypeAAS, shellRecentAssetID, issuer, "shellRecentRelationship")
	require.True(t, insertGrant(t, home, relation))

	for _, api := range []environmentReadClient{standalone, environment} {
		verifyShellRecentWireContract(t, api)
		verifyShellRecentMaskedSelectors(t, api)
		nested := getShellRecentPage(t, api, "shellRecentNested", nil)
		require.Len(t, nested.Result, 1)
		require.Equal(t, []map[string]any{{"name": "batch", "value": "brass"}}, nested.Result[0].Specific)
		missing := getShellRecentPage(t, api, "shellRecentOne", url.Values{"cursor": {common.EncodeString(shellQueryIDs[1] + "-missing")}})
		hidden := getShellRecentPage(t, api, "shellRecentOne", url.Values{"cursor": {common.EncodeString(shellQueryIDs[2])}})
		require.Equal(t, missing, hidden)
		require.Empty(t, hidden.Result)
		require.Empty(t, hidden.Metadata)
		denied := api.request(t, "shellRecentRelationship", http.MethodGet, auth.ShellRecentChangesPattern, nil, "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
	}
}

func TestLegacyShellRecentChangesOnOrdinaryServices(t *testing.T) {
	f := newFixture(t)
	storeShellIdentifierModels(t, f)
	storeFullShell(t, f)
	storeShellRecentAsset(t, f)
	issuer, issue := recorderTestIdentity(t)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": shellRecentRules()}})
	require.NoError(t, err)
	normal := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=shell-recent-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", raw), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + f.url.String()}
	for _, service := range []string{"aasrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, service), normal), issue: issue}
		verifyShellRecentWireContract(t, api)
	}
}

func storeShellRecentAsset(t *testing.T, f *scopeFixture) {
	t.Helper()
	asset := types.NewAssetInformation(types.AssetKindInstance)
	global := shellRecentGlobalID
	asset.SetGlobalAssetID(&global)
	item := types.NewSpecificAssetID("batch", "brass")
	item.SetExternalSubjectID(publicAssetReference("scoped-subject", "nested"))
	asset.SetSpecificAssetIDs([]types.ISpecificAssetID{item})
	shell := types.NewAssetAdministrationShell(shellRecentAssetID, asset)
	administration := types.NewAdministrativeInformation()
	created, updated := "2026-03-01T10:00:00Z", "2026-03-01T11:00:00Z"
	administration.SetCreatedAt(&created)
	administration.SetUpdatedAt(&updated)
	shell.SetAdministration(administration)
	persistShellFixture(t, f, shell)
}

type shellRecentWire struct {
	Result []struct {
		ID       string           `json:"id"`
		Created  string           `json:"createdAt"`
		Updated  string           `json:"updatedAt"`
		GlobalID string           `json:"globalAssetId"`
		Specific []map[string]any `json:"specificAssetIds"`
	} `json:"result"`
	Metadata map[string]string `json:"paging_metadata"`
}

func getShellRecentPage(t *testing.T, api environmentReadClient, actor string, params url.Values) shellRecentWire {
	t.Helper()
	path := auth.ShellRecentChangesPattern
	if len(params) != 0 {
		path += "?" + params.Encode()
	}
	answer := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, answer.Status, string(answer.Body))
	require.Empty(t, answer.Header.Get("ETag"))
	var page shellRecentWire
	require.NoError(t, json.Unmarshal(answer.Body, &page))
	require.NotNil(t, page.Result)
	return page
}

func verifyShellRecentWireContract(t *testing.T, api environmentReadClient) {
	t.Helper()
	page := getShellRecentPage(t, api, "shellRecent", url.Values{"limit": {"1"}})
	require.Empty(t, page.Result)
	require.Equal(t, map[string]string{"cursor": common.EncodeString(shellQueryIDs[0])}, page.Metadata)
	params := url.Values{"limit": {"1"}, "cursor": {page.Metadata["cursor"]}}
	selected := getShellRecentPage(t, api, "shellRecent", params)
	require.Len(t, selected.Result, 1)
	require.Equal(t, shellQueryIDs[0], selected.Result[0].ID)
	require.Equal(t, "2026-01-02T03:04:05.000000010Z", selected.Result[0].Created)
	require.Equal(t, "2026-01-02T03:04:06.000000310Z", selected.Result[0].Updated)
	require.Equal(t, "urn:public:global:A", selected.Result[0].GlobalID)
	require.Equal(t, []map[string]any{{"name": "batch", "value": "green"}}, selected.Result[0].Specific)
	require.Equal(t, map[string]string{"cursor": common.EncodeString(shellQueryIDs[1])}, selected.Metadata)
	masked := getShellRecentPage(t, api, "shellRecentMasked", params)
	require.Len(t, masked.Result, 1)
	require.Empty(t, masked.Result[0].GlobalID)
	require.Equal(t, selected.Result[0].Specific, masked.Result[0].Specific)

	exact := getShellRecentPage(t, api, "shellRecent", url.Values{"updatedFrom": {selected.Result[0].Updated}, "limit": {"1"}})
	require.Len(t, exact.Result, 1)
	require.Equal(t, shellQueryIDs[0], exact.Result[0].ID)
	later := getShellRecentPage(t, api, "shellRecent", url.Values{"updatedFrom": {"2026-01-02T03:04:06.000000311Z"}, "limit": {"1"}})
	require.Len(t, later.Result, 1)
	require.NotEqual(t, shellQueryIDs[0], later.Result[0].ID)

	assets := getShellRecentPage(t, api, "shellRecentAsset", url.Values{"assetIds": {shellRecentAssetSelector(t, "batch", "brass")}})
	require.Len(t, assets.Result, 1)
	require.Equal(t, shellRecentAssetID, assets.Result[0].ID)
	require.Equal(t, shellRecentGlobalID, assets.Result[0].GlobalID)
	require.Len(t, assets.Result[0].Specific, 1)
	require.Contains(t, assets.Result[0].Specific[0], "externalSubjectId")
}

func verifyShellRecentMaskedSelectors(t *testing.T, api environmentReadClient) {
	t.Helper()
	params := url.Values{"assetIds": {shellRecentAssetSelector(t, "globalAssetId", "urn:public:global:A")}}
	visible := getShellRecentPage(t, api, "shellRecent", params)
	require.Len(t, visible.Result, 1)
	require.Equal(t, shellQueryIDs[0], visible.Result[0].ID)
	hidden := getShellRecentPage(t, api, "shellRecentMasked", params)
	require.Empty(t, hidden.Result)
	require.Empty(t, hidden.Metadata)
}

func shellRecentAssetSelector(t *testing.T, name, value string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"name": name, "value": value})
	require.NoError(t, err)
	return common.EncodeString(string(raw))
}
