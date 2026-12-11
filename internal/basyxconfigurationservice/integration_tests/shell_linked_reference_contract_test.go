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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	linkedShellID    = "urn:fixture:linked-shell:A"
	linkedSubmodelID = "urn:fixture:linked-submodel:B"
	linkedMissingID  = "urn:fixture:dangling"
	linkedOtherID    = "urn:fixture:unlinked"
)

func linkedReferencePath(shellID, targetID string) string {
	return "/shells/" + common.EncodeString(shellID) + "/submodels/" + common.EncodeString(targetID) + "/$reference"
}

func seedLinkedReference(t *testing.T, f *scopeFixture) {
	t.Helper()
	asset := types.NewAssetInformation(types.AssetKindInstance)
	assetID := "urn:fixture:linked-asset"
	asset.SetGlobalAssetID(&assetID)
	shell := types.NewAssetAdministrationShell(linkedShellID, asset)
	name := "LinkedShell"
	shell.SetIDShort(&name)
	for _, id := range []string{linkedSubmodelID, linkedMissingID, linkedEmptyPathID, linkedValueID, linkedTreeDepthID} {
		refs := append(shell.Submodels(), types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)}))
		shell.SetSubmodels(refs)
	}
	persistShellFixture(t, f, shell)
	seedLinkedMetadata(t, f)
	seedLinkedValue(t, f)
	seedLinkedTreeDepth(t, f)
	storeMetadataFixture(t, f, types.NewSubmodel(linkedOtherID))
	storeMetadataFixture(t, f, types.NewSubmodel(linkedEmptyPathID))
}

func linkedReferenceRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	target := linkedReferencePath(linkedShellID, linkedSubmodelID)
	rules := []map[string]any{
		elementReadTestRule("linkedAll", "/shells/*"), elementReadTestRule("linkedParent", parent), elementReadTestRule("linkedTarget", target),
		elementReadTestRule("linkedParentFormula", target), elementReadTestRule("linkedTargetFormula", parent),
		elementReadTestRule("linkedMaskedParent", parent, "$aas#submodels[]"), elementReadTestRule("linkedMaskedParent", target),
	}
	for _, cfg := range []struct{ actor, path, field string }{{"linkedParentFormula", parent, "$aas#idShort"}, {"linkedTargetFormula", target, "$sm#idShort"}} {
		rule := elementReadTestRule(cfg.actor, cfg.path)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(cfg.field, "NoSuchName")}}
		rules = append(rules, rule)
	}
	rules = append(rules, linkedMetadataRules()...)
	rules = append(rules, linkedPathRules()...)
	rules = append(rules, linkedValueRules()...)
	rules = append(rules, linkedFullRules()...)
	rules = append(rules, linkedElementPageRules()...)
	return append(rules, linkedElementPointRules()...)
}

func verifyLinkedReferenceResponse(t *testing.T, api environmentReadClient, actor, path string) string {
	t.Helper()
	resp := verifyLinkedReadValidators(t, api, actor, path)
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:fixture:linked-submodel:B"}]}`, string(resp.Body))
	return resp.Header.Get("ETag")
}

func verifyLinkedReadValidators(t *testing.T, api environmentReadClient, actor, path string) testenv.HTTPResult {
	t.Helper()
	resp := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, resp.Status, string(resp.Body))
	tag := resp.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, conditional := range []string{tag, "*"} {
		again := api.request(t, actor, http.MethodGet, path, nil, conditional)
		require.Equal(t, http.StatusNotModified, again.Status, string(again.Body))
		require.Empty(t, again.Body)
		require.Equal(t, tag, again.Header.Get("ETag"))
	}
	stale := api.request(t, actor, http.MethodGet, path, nil, `"older"`)
	require.Equal(t, http.StatusOK, stale.Status, string(stale.Body))
	require.JSONEq(t, string(resp.Body), string(stale.Body))
	require.Equal(t, tag, stale.Header.Get("ETag"))
	return resp
}

func checkLinkedReferenceStage(t *testing.T, api environmentReadClient, actor, path string, status int, detail string) {
	t.Helper()
	for _, condition := range []string{"", "*", `"older"`} {
		response := api.request(t, actor, http.MethodGet, path, nil, condition)
		require.Equal(t, status, response.Status, string(response.Body))
		require.Empty(t, response.Header.Get("ETag"))
		if detail != "" {
			require.Contains(t, string(response.Body), detail)
		}
	}
}

func verifyLinkedReferences(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	verifyLinkedMetadata(t, clients...)
	path := linkedReferencePath(linkedShellID, linkedSubmodelID)
	for _, api := range clients {
		_ = verifyLinkedReferenceResponse(t, api, "linkedAll", path)
		_ = verifyLinkedReferenceResponse(t, api, "linkedMaskedParent", path)
		padded := "/shells/" + base64.URLEncoding.EncodeToString([]byte(linkedShellID)) + "/submodels/" + base64.URLEncoding.EncodeToString([]byte(linkedSubmodelID)) + "/$reference"
		require.NotEqual(t, path, padded)
		_ = verifyLinkedReferenceResponse(t, api, "linkedAll", padded)
		for _, tc := range []struct {
			actor, path string
			status      int
			detail      string
		}{
			{"linkedAll", "/shells/~/submodels/" + common.EncodeString(linkedSubmodelID) + "/$reference", 400, ""},
			{"linkedAll", "/shells/" + common.EncodeString(linkedShellID) + "/submodels/~/$reference", 400, ""},
			{"linkedAll", linkedReferencePath("urn:fixture:missing-shell", linkedSubmodelID), 404, "AASREPO-GETAASBYID-AASNOTFOUND"},
			{"linkedAll", linkedReferencePath(linkedShellID, linkedOtherID), 404, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND"},
			{"linkedAll", linkedReferencePath(linkedShellID, linkedMissingID), 404, linkedMissingID},
			{"linkedParentFormula", path, 404, "AASREPO-GETAASBYID-AASNOTFOUND"},
			{"linkedTargetFormula", path, 404, linkedSubmodelID},
			{"linkedParent", path, 403, ""}, {"linkedTarget", path, 403, ""}, {"linkedNeither", path, 403, ""},
		} {
			checkLinkedReferenceStage(t, api, tc.actor, tc.path, tc.status, tc.detail)
		}
	}
}

func linkedResourceGrant(t *testing.T, f *scopeFixture, kind, id, issuer, actor string) rebac.Grant {
	t.Helper()
	query := dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id))
	if kind == rebac.TypeSubmodel {
		query = dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(id))
	}
	var uid string
	require.NoError(t, readRow(t, f.db, query, &uid))
	g := grant(rebac.ResourceKey(kind, uid))
	g.SubjectIssuer, g.SubjectName, g.Relation = issuer, actor, "viewer"
	g.SubjectKey = rebac.UserKey(issuer, actor)
	return g
}

func verifyLinkedReferenceGrants(t *testing.T, f *scopeFixture, issuer string, home, other *sql.DB, clients ...environmentReadClient) {
	t.Helper()
	path := linkedReferencePath(linkedShellID, linkedSubmodelID)
	expect := func(actor string, ok bool) {
		t.Helper()
		for _, api := range clients {
			if ok {
				_ = verifyLinkedReferenceResponse(t, api, actor, path)
				verifyLinkedMetadataResponse(t, api, actor, "")
			} else {
				checkLinkedReferenceStage(t, api, actor, path, http.StatusForbidden, "")
				checkLinkedReferenceStage(t, api, actor, linkedMetadataPath(linkedShellID, linkedSubmodelID), http.StatusForbidden, "")
			}
		}
	}
	shell := linkedResourceGrant(t, f, rebac.TypeAAS, linkedShellID, issuer, "linkedNeither")
	submodel := linkedResourceGrant(t, f, rebac.TypeSubmodel, linkedSubmodelID, issuer, "linkedNeither")
	if other != nil {
		require.True(t, insertGrant(t, other, shell))
		require.True(t, insertGrant(t, other, submodel))
		expect("linkedNeither", false)
	}
	require.True(t, insertGrant(t, home, shell))
	for _, api := range clients {
		checkLinkedReferenceStage(t, api, "linkedNeither", path, http.StatusNotFound, "SMREPO-404-GetSubmodelByIDReference-NotFound-SubmodelNotFound")
		checkLinkedReferenceStage(t, api, "linkedNeither", linkedMetadataPath(linkedShellID, linkedSubmodelID), http.StatusNotFound, "SMREPO-404-GetSubmodelByIDMetadata-NotFound-SubmodelNotFound")
	}
	if other != nil {
		verifyLinkedPathGrants(t, home, other, shell, submodel, clients...)
	}
	verifyLinkedApproval(t, home, other, submodel.ObjectUUID, shell.ObjectUUID, clients...)
	require.True(t, insertGrant(t, home, submodel))
	expect("linkedNeither", true)
	removeTestGrant(t, home, shell)
	expect("linkedNeither", false)
	removeTestGrant(t, home, submodel)
	for _, c := range []struct{ actor, kind, id string }{{"linkedParent", rebac.TypeSubmodel, linkedSubmodelID}, {"linkedTarget", rebac.TypeAAS, linkedShellID}} {
		g := linkedResourceGrant(t, f, c.kind, c.id, issuer, c.actor)
		require.True(t, insertGrant(t, home, g))
		expect(c.actor, true)
		removeTestGrant(t, home, g)
		expect(c.actor, false)
	}
}

func verifyLinkedReferenceRevisionOwner(t *testing.T, f *scopeFixture, clients ...environmentReadClient) {
	t.Helper()
	path := linkedReferencePath(linkedShellID, linkedSubmodelID)
	original := verifyLinkedReferenceResponse(t, clients[0], "linkedAll", path)
	metadataPath := linkedMetadataPath(linkedShellID, linkedSubmodelID)
	originalMetadata := verifyLinkedMetadataResponse(t, clients[0], "linkedAll", "")
	pathURL := linkedPathsURL(linkedShellID, linkedSubmodelID)
	pathTag := clients[0].request(t, "linkedAll", http.MethodGet, pathURL, nil, "").Header.Get("ETag")
	require.NotEmpty(t, pathTag)
	advance := func(kind, id string) {
		t.Helper()
		ds := dialect.Update("public.resource_revision").Set(goqu.Record{"revision": goqu.Func("nextval", "public.basyx_resource_revision_seq")}).Where(goqu.Ex{"kind": kind, "identifier": id})
		query, args, err := ds.Prepared(true).ToSQL()
		require.NoError(t, err)
		result, err := f.db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
		affected, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, affected)
	}
	advance("aas", linkedShellID)
	for _, api := range clients {
		samePath := api.request(t, "linkedAll", http.MethodGet, pathURL, nil, pathTag)
		require.Equal(t, http.StatusNotModified, samePath.Status, string(samePath.Body))
		require.Equal(t, pathTag, samePath.Header.Get("ETag"))
		same := api.request(t, "linkedAll", http.MethodGet, path, nil, original)
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Empty(t, same.Body)
		sameMetadata := api.request(t, "linkedAll", http.MethodGet, metadataPath, nil, originalMetadata)
		require.Equal(t, http.StatusNotModified, sameMetadata.Status, string(sameMetadata.Body))
	}
	advance("submodel", linkedSubmodelID)
	for _, api := range clients {
		changedPath := api.request(t, "linkedAll", http.MethodGet, pathURL, nil, pathTag)
		require.Equal(t, http.StatusOK, changedPath.Status, string(changedPath.Body))
		require.NotEmpty(t, changedPath.Header.Get("ETag"))
		require.NotEqual(t, pathTag, changedPath.Header.Get("ETag"))
		changed := api.request(t, "linkedAll", http.MethodGet, path, nil, original)
		require.Equal(t, http.StatusOK, changed.Status, string(changed.Body))
		require.NotEmpty(t, changed.Header.Get("ETag"))
		require.NotEqual(t, original, changed.Header.Get("ETag"))
		changedMetadata := api.request(t, "linkedAll", http.MethodGet, metadataPath, nil, originalMetadata)
		require.Equal(t, http.StatusOK, changedMetadata.Status, string(changedMetadata.Body))
		require.NotEqual(t, originalMetadata, changedMetadata.Header.Get("ETag"))
	}
}

func TestOrdinaryShellLinkedReference(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	seedLinkedReference(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": linkedReferenceRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=true", "ABAC_POLICY_SCOPE=linked-reference-fixture", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	var clients []environmentReadClient
	for _, service := range []string{"aasenvironmentservice", "aasrepositoryservice"} {
		clients = append(clients, environmentReadClient{base: startPolicyService(t, processBinary(t, service), env), issue: issue})
	}
	verifyLinkedReferences(t, clients...)
	verifyLinkedPathReads(t, false, clients...)
	verifyLinkedValueReads(t, clients...)
	verifyLinkedFullReads(t, clients...)
	verifyLinkedElementPages(t, false, clients...)
	verifyLinkedElementPoints(t, false, clients...)
	verifyLinkedReferenceRevisionOwner(t, f, clients...)
	verifyLinkedReferenceGrants(t, f, issuer, f.db, nil, clients...)
}
