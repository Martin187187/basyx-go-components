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
	"os"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const (
	stockShellNameWithMatch = "urn:fixture:stock-shell-name:mixed"
	stockShellNameNoMatch   = "urn:fixture:stock-shell-name:no-match"
	stockShellNameEmpty     = "urn:fixture:stock-shell-name:empty"
	stockShellNameWrongType = "urn:fixture:stock-shell-name:wrong-type"
	stockShellNameMissing   = "urn:fixture:stock-shell-name:missing"
)

func TestStockShellSpecificAssetNameThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	stock, viewer := loadStockShellNamePolicy(t)
	issuer, issue := stockShellNameIdentity(t)
	rules := []any{stockShellNameReadRule(viewer, stockShellNameReadRoutes()),
		elementReadTestRule("splitStockViewer", fullShellPath(stockShellNameNoMatch), "$aas#assetInformation.specificAssetIds[].externalSubjectId")}
	f, alpha, _, repo, environment, _ := directCreateProcessesWithIdentity(t, "aasrepositoryservice", rules, issuer, issue)
	storeStockShellNameFixtures(t, f)
	_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, storeStockShellNameFixtures)
	protected := []environmentReadClient{repo, environment}
	for i, api := range protected {
		checkStockShellNamePointParity(t, legacy[i], api)
		checkStockShellNameCompleteRule(t, api)
	}
	checkScopedStockShellNameGrant(t, f, alpha, issuer, protected)
	checkStockShellNamePublication(t, alpha, stock, viewer)
}

func loadStockShellNamePolicy(t *testing.T) ([]byte, auth.MaterializedABACRule) {
	t.Helper()
	stock, err := os.ReadFile("../../../cmd/aasrepositoryservice/config/access_rules/access-rules.json")
	require.NoError(t, err)
	raw := sha256.Sum256(stock)
	require.Equal(t, "a541197acfd1468e97f4a57e1e185fd118efb9eea20efd92462c7b8448bc10dc", hex.EncodeToString(raw[:]))
	materialized, err := auth.MaterializeABACPolicy(stock, chi.NewRouter(), "")
	require.NoError(t, err)
	require.Len(t, materialized.Rules, 4)
	viewer := materialized.Rules[2]
	require.Equal(t, []string{"READ"}, viewer.Rights)
	require.JSONEq(t, `[{"IDENTIFIABLE":"$aas(\"*\")"}]`, string(viewer.ObjectsJSON))
	require.JSONEq(t, `[{"FRAGMENT":"$aas#assetInformation.specificAssetIds[]",
		"CONDITION":{"$eq":[{"$field":"$aas#assetInformation.specificAssetIds[].name"},{"$strVal":"customerPartId"}]}}]`,
		string(viewer.FiltersJSON))
	return stock, viewer
}

func stockShellNameIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(subject, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject,
			"exp": expiry.Unix(), "role": "viewer"})
	}
}

func stockShellNameReadRoutes() []map[string]string {
	var objects []map[string]string
	for _, id := range []string{stockShellNameWithMatch, stockShellNameNoMatch, stockShellNameEmpty, stockShellNameWrongType, stockShellNameMissing} {
		for _, suffix := range []string{"", "/asset-information"} {
			objects = append(objects, map[string]string{"ROUTE": fullShellPath(id) + suffix})
		}
	}
	return objects
}

func stockShellNameReadRule(viewer auth.MaterializedABACRule, objects []map[string]string) map[string]any {
	return map[string]any{
		"ACL": map[string]any{"ATTRIBUTES": json.RawMessage(viewer.AttributesJSON),
			"RIGHTS": viewer.Rights, "ACCESS": viewer.Access},
		"OBJECTS":    objects,
		"FORMULA":    json.RawMessage(viewer.FormulaJSON),
		"FILTERLIST": json.RawMessage(viewer.FiltersJSON),
	}
}

func storeStockShellNameFixtures(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, row := range []struct {
		id, assetType string
		names         []string
	}{
		{stockShellNameWithMatch, "viewer-visible", []string{"vendorPartId", "customerPartId"}},
		{stockShellNameNoMatch, "viewer-visible", []string{"vendorPartId", "CustomerPartId"}},
		{stockShellNameEmpty, "viewer-visible", nil},
		{stockShellNameWrongType, "viewer-hidden", []string{"customerPartId"}},
	} {
		information := types.NewAssetInformation(types.AssetKindInstance)
		global := row.id + ":asset"
		information.SetGlobalAssetID(&global)
		information.SetAssetType(&row.assetType)
		ids := make([]types.ISpecificAssetID, 0, len(row.names))
		for _, name := range row.names {
			specific := types.NewSpecificAssetID(name, name+"-value")
			specific.SetSemanticID(publicAssetReference(name+"-semantic", ""))
			specific.SetExternalSubjectID(publicAssetReference(name+"-subject", name+"-parent"))
			specific.SetSupplementalSemanticIDs([]types.IReference{publicAssetReference(name+"-supplement", "")})
			ids = append(ids, specific)
		}
		information.SetSpecificAssetIDs(ids)
		shell := types.NewAssetAdministrationShell(row.id, information)
		persistShellFixture(t, f, shell)
	}
}

func stockShellNameAsset(t *testing.T, raw []byte, root bool) map[string]any {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(raw, &document))
	if root {
		asset, ok := document["assetInformation"].(map[string]any)
		require.True(t, ok)
		return asset
	}
	return document
}

func stockShellNames(t *testing.T, asset map[string]any, names ...string) []any {
	t.Helper()
	if len(names) == 0 {
		require.NotContains(t, asset, "specificAssetIds")
		return nil
	}
	ids, ok := asset["specificAssetIds"].([]any)
	require.True(t, ok)
	require.Len(t, ids, len(names))
	for i, raw := range ids {
		id, ok := raw.(map[string]any)
		require.True(t, ok)
		require.Equal(t, names[i], id["name"])
	}
	return ids
}

func checkStockShellNamePointParity(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, suffix := range []string{"", "/asset-information"} {
		for _, id := range []string{stockShellNameWithMatch, stockShellNameNoMatch, stockShellNameEmpty} {
			path := fullShellPath(id) + suffix
			before := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
			after := guarded.request(t, "viewer", http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, before.Status, string(before.Body))
			require.Equal(t, before.Status, after.Status, string(after.Body))
			require.Equal(t, before.Body, after.Body, path)
			tag := before.Header.Get("ETag")
			require.NotEmpty(t, tag)
			require.Equal(t, tag, after.Header.Get("ETag"), path)
			cached := guarded.request(t, "viewer", http.MethodGet, path, nil, tag)
			require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
			require.Equal(t, tag, cached.Header.Get("ETag"))
			require.Empty(t, cached.Body)
			asset := stockShellNameAsset(t, after.Body, suffix == "")
			if id == stockShellNameWithMatch {
				for _, item := range stockShellNames(t, asset, "vendorPartId", "customerPartId") {
					require.Contains(t, item, "semanticId")
					require.Contains(t, item, "externalSubjectId")
					require.Contains(t, item, "supplementalSemanticIds")
				}
			} else {
				stockShellNames(t, asset)
			}
		}
		for _, id := range []string{stockShellNameWrongType, stockShellNameMissing} {
			for _, api := range []environmentReadClient{legacy, guarded} {
				res := api.request(t, "viewer", http.MethodGet, fullShellPath(id)+suffix, nil, "")
				require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
				require.Empty(t, res.Header.Get("ETag"))
			}
		}
	}
}

func checkStockShellNameCompleteRule(t *testing.T, api environmentReadClient) {
	t.Helper()
	got := api.request(t, "splitStockViewer", http.MethodGet, fullShellPath(stockShellNameNoMatch), nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	asset := stockShellNameAsset(t, got.Body, true)
	for _, id := range stockShellNames(t, asset, "vendorPartId", "CustomerPartId") {
		require.Contains(t, id, "semanticId")
		require.NotContains(t, id, "externalSubjectId")
		require.Contains(t, id, "supplementalSemanticIds")
	}
}

func checkScopedStockShellNameGrant(t *testing.T, f *scopeFixture, alpha *sql.DB, issuer string, apis []environmentReadClient) {
	t.Helper()
	const actor = "stockScopeViewer"
	grant := linkedResourceGrant(t, f, rebac.TypeAAS, stockShellNameNoMatch, issuer, actor)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	for _, api := range apis {
		got := api.request(t, actor, http.MethodGet, fullShellPath(stockShellNameNoMatch), nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		stockShellNames(t, stockShellNameAsset(t, got.Body, true))
	}
	require.True(t, insertGrant(t, alpha, grant))
	for _, api := range apis {
		got := api.request(t, actor, http.MethodGet, fullShellPath(stockShellNameNoMatch), nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		for _, id := range stockShellNames(t, stockShellNameAsset(t, got.Body, true), "vendorPartId", "CustomerPartId") {
			require.Contains(t, id, "externalSubjectId")
		}
	}
}

func checkStockShellNamePublication(t *testing.T, alpha *sql.DB, stock []byte, viewer auth.MaterializedABACRule) {
	t.Helper()
	publisher, err := abacpolicy.NewRepository(alpha, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), stock, "stock-shell-name-exact")
	require.NoError(t, err)

	match := stockShellNameReadRule(viewer, stockShellNameReadRoutes())
	var filter []map[string]any
	require.NoError(t, json.Unmarshal(viewer.FiltersJSON, &filter))
	filter[0]["MATCH"] = true
	match["FILTERLIST"] = filter
	for _, rule := range []map[string]any{match,
		stockShellNameReadRule(viewer, []map[string]string{{"ROUTE": "/shells"}}),
		stockShellNameReadRule(viewer, []map[string]string{{"ROUTE": "/shells/*"}}),
	} {
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
		require.NoError(t, err)
		_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "stock-shell-name-boundary")
		require.ErrorContains(t, err, "ENFORCEMENT-POLICY-")
	}
}
