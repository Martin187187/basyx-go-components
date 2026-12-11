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
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const fullShellID = "urn:fixture:shell-document"
const shellDocumentSubmodel = "urn:fixture:shell-document:Submodel"
const shellDocumentHidden = "FilteredChild"

func fullShellPath(id string) string {
	return "/shells/" + common.EncodeString(id)
}

func fullShellRules() []any {
	path := fullShellPath(fullShellID)
	list := "$aas#assetInformation.specificAssetIds[]"
	subject := list + ".externalSubjectId"
	refs := "$aas#submodels[]"
	match := elementReadTestRule("shellReferenceMatch", path)
	match["FILTER"] = map[string]any{"MATCH": true, "FRAGMENT": refs + ".keys[]",
		"CONDITION": queryFieldEquals(refs+".keys[].value", shellDocumentSubmodel)}
	hidden := elementReadTestRule("shellRowDenied", path)
	hidden["OBJECTS"] = []map[string]string{{"ROUTE": path}, {"ROUTE": fullShellPath(fullShellID + ":missing")}}
	hidden["FORMULA"] = map[string]any{"$and": []any{hidden["FORMULA"], queryFieldEquals("$aas#idShort", "MissingName")}}
	return []any{
		elementReadTestRule("readShellDocument", path),
		elementReadTestRule("readShellMasks", path, "$aas#idShort", "$aas#assetInformation.globalAssetId", "$aas#assetInformation.assetType"),
		elementReadTestRule("readShellHiddenReferences", path, refs),
		elementReadTestRule("readShellHiddenKeys", path, refs+".keys[]"),
		elementReadTestRule("readShellNestedOverlap", path, list),
		elementReadTestRule("readShellNestedOverlap", path, subject),
		elementReadTestRule("readShellReferenceOverlap", path, refs),
		elementReadTestRule("readShellReferenceOverlap", path, refs+".keys[]"),
		match, hidden,
	}
}

func TestProtectedShellDocument(t *testing.T) {
	fixture, home, issuer, standalone, environment, _ := directCreateProcesses(t, "aasrepositoryservice", fullShellRules())
	storeFullShell(t, fixture)
	p := fullShellPath(fullShellID)
	other := fixture.service(t, fixture.beta, "beta")
	g := linkedResourceGrant(t, fixture, rebac.TypeAAS, fullShellID, issuer, "shellRelation")
	require.True(t, insertGrant(t, other, g))
	require.Equal(t, http.StatusForbidden, standalone.request(t, "shellRelation", http.MethodGet, p, nil, "").Status)
	require.True(t, insertGrant(t, home, g))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkFullShell(t, api)
		checkFullShellProtected(t, api)
	}
}

func TestOrdinaryShellDocument(t *testing.T) {
	fixture := newFixture(t)
	storeFullShell(t, fixture)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": fullShellRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=shell-document-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + fixture.url.String()}
	for _, name := range []string{"aasrepositoryservice", "aasenvironmentservice"} {
		checkFullShell(t, environmentReadClient{base: startPolicyService(t, processBinary(t, name), env), issue: issue})
	}
}

func storeFullShell(t *testing.T, f *scopeFixture) {
	t.Helper()
	asset := types.NewAssetInformation(types.AssetKindInstance)
	global, assetType := "urn:fixture:shell-document:asset", "Workbench"
	asset.SetGlobalAssetID(&global)
	asset.SetAssetType(&assetType)
	thumbnail, contentType := types.NewResource("https://example.test/thumbnail"), "image/png"
	thumbnail.SetContentType(&contentType)
	asset.SetDefaultThumbnail(thumbnail)
	specific := types.NewSpecificAssetID("batch", "PrivateLine")
	specific.SetExternalSubjectID(publicAssetReference("scoped-subject", "nested"))
	asset.SetSpecificAssetIDs([]types.ISpecificAssetID{specific})
	shell := types.NewAssetAdministrationShell(fullShellID, asset)
	name := "FullDocument"
	shell.SetIDShort(&name)
	shell.SetDisplayName([]types.ILangStringNameType{types.NewLangStringNameType("en", "Workbench")})
	shell.SetDescription([]types.ILangStringTextType{types.NewLangStringTextType("en", "Shell document")})
	admin := types.NewAdministrativeInformation()
	version := "2"
	admin.SetVersion(&version)
	shell.SetAdministration(admin)
	shell.SetDerivedFrom(publicAssetReference("origin", "previous"))
	source := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{
		types.NewKey(types.KeyTypesSubmodel, shellDocumentSubmodel),
		types.NewKey(types.KeyTypesProperty, shellDocumentHidden),
	})
	source.SetReferredSemanticID(publicAssetReference("meaning", "meaning-parent"))
	shell.SetSubmodels([]types.IReference{source, types.NewReference(types.ReferenceTypesModelReference,
		[]types.IKey{types.NewKey(types.KeyTypesSubmodel, "urn:fixture:shell-document:Other")})})
	persistShellFixture(t, f, shell)
}

func decodeFullShell(t *testing.T, api environmentReadClient, actor string) map[string]any {
	t.Helper()
	res := api.request(t, actor, http.MethodGet, fullShellPath(fullShellID), nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	var projection map[string]any
	require.NoError(t, json.Unmarshal(res.Body, &projection))
	require.Equal(t, fullShellID, projection["id"])
	return projection
}

func checkFullShell(t *testing.T, api environmentReadClient) {
	t.Helper()
	full := decodeFullShell(t, api, "readShellDocument")
	require.Equal(t, "AssetAdministrationShell", full["modelType"])
	require.Equal(t, "FullDocument", full["idShort"])
	require.Equal(t, map[string]any{"version": "2"}, full["administration"])
	require.Equal(t, []any{map[string]any{"language": "en", "text": "Shell document"}}, full["description"])
	require.Equal(t, []any{map[string]any{"language": "en", "text": "Workbench"}}, full["displayName"])
	require.Contains(t, full, "derivedFrom")
	info := full["assetInformation"].(map[string]any)
	require.Equal(t, "Workbench", info["assetType"])
	require.Equal(t, map[string]any{"path": "https://example.test/thumbnail", "contentType": "image/png"}, info["defaultThumbnail"])
	require.Len(t, full["submodels"], 2)
	masked := decodeFullShell(t, api, "readShellMasks")
	require.NotContains(t, masked, "idShort")
	info = masked["assetInformation"].(map[string]any)
	require.NotContains(t, info, "assetType")
	require.NotContains(t, info, "globalAssetId")
	require.NotContains(t, decodeFullShell(t, api, "readShellHiddenReferences"), "submodels")
	require.NotContains(t, decodeFullShell(t, api, "readShellHiddenKeys"), "submodels")
	checkFullShellReferenceMatch(t, api, full)
}

func checkFullShellReferenceMatch(t *testing.T, api environmentReadClient, full map[string]any) {
	t.Helper()
	matched := decodeFullShell(t, api, "shellReferenceMatch")
	references := matched["submodels"].([]any)
	require.Len(t, references, 1)
	reference := references[0].(map[string]any)
	require.Equal(t, []any{map[string]any{"type": "Submodel", "value": shellDocumentSubmodel}}, reference["keys"])
	require.Equal(t, full["submodels"].([]any)[0].(map[string]any)["referredSemanticId"], reference["referredSemanticId"])
	payload, err := json.Marshal(reference)
	require.NoError(t, err)
	require.NotContains(t, string(payload), shellDocumentHidden)
}

func checkFullShellProtected(t *testing.T, api environmentReadClient) {
	t.Helper()
	require.Equal(t, decodeFullShell(t, api, "readShellDocument"), decodeFullShell(t, api, "shellRelation"))
	require.NotContains(t, decodeFullShell(t, api, "readShellReferenceOverlap"), "submodels")
	nested := decodeFullShell(t, api, "readShellNestedOverlap")["assetInformation"].(map[string]any)
	require.NotContains(t, nested["specificAssetIds"].([]any)[0], "externalSubjectId")
	for _, id := range []string{fullShellID, fullShellID + ":missing"} {
		denied := api.request(t, "shellRowDenied", http.MethodGet, fullShellPath(id), nil, "")
		require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
	}
	path := fullShellPath(fullShellID)
	result := api.request(t, "readShellDocument", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	tag := result.Header.Get("ETag")
	require.NotEmpty(t, tag)
	unchanged := api.request(t, "readShellDocument", http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, unchanged.Status, string(unchanged.Body))
	require.Equal(t, tag, unchanged.Header.Get("ETag"))
}
