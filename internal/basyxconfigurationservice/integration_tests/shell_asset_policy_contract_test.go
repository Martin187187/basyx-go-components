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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const (
	shippedShellAssetPolicyPath = "../../aasrepository/security_tests/security_env/access-rules.json"
	shippedShellType            = "urn:example:aas:viewer:allowed"
	shippedShellBlocked         = "urn:example:aas:viewer:hidden"
	shippedShellKey             = "urn:example:aas:viewer:key"
	shippedShellBoth            = "urn:example:aas:viewer:two-branches"
	shippedShellMissing         = "urn:example:aas:viewer:missing"
	shippedShellReference       = "urn:example:aas:viewer:linked-submodel"
)

func TestShippedShellAssetReadRuleThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	stock, formula := shippedShellAssetFormula(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(subject, audience string, expiry time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": expiry.Unix()}
		switch subject {
		case "viewer", "editor":
			claims["role"] = subject
		case "nonStringViewer":
			claims["role"] = []string{"viewer"}
		}
		return sign(claims)
	}
	f, alpha, _, protected, protectedEnv, _ := directCreateProcessesWithIdentity(t, "aasrepositoryservice", shippedShellAssetReadRules(formula), issuer, issue)
	storeShippedShellAssets(t, f)
	_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, storeShippedShellAssets)
	for i, api := range []environmentReadClient{protected, protectedEnv} {
		checkShippedShellOwnership(t, legacy[i], api)
		checkShippedShellAssetCollections(t, legacy[i], false)
		checkShippedShellAssetCollections(t, api, true)
	}
	assertShippedShellScopes(t, f, alpha, issuer, []environmentReadClient{protected, protectedEnv})
	publisher, err := abacpolicy.NewRepository(alpha, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), stock, "stock-shell-exact")
	require.NoError(t, err)
}

func shippedShellAssetFormula(t *testing.T) ([]byte, json.RawMessage) {
	t.Helper()
	stock, err := os.ReadFile(shippedShellAssetPolicyPath)
	require.NoError(t, err)
	var input struct {
		ABAC struct {
			Definitions []struct {
				Name    string          `json:"name"`
				Formula json.RawMessage `json:"formula"`
			} `json:"DEFFORMULAS"`
		} `json:"AllAccessPermissionRules"`
	}
	require.NoError(t, json.Unmarshal(stock, &input))
	for _, definition := range input.ABAC.Definitions {
		if definition.Name == "viewer_visible_or_key" {
			return stock, definition.Formula
		}
	}
	t.Fatal("shipped viewer formula is missing")
	return nil, nil
}

func shippedShellAssetReadRules(formula json.RawMessage) []any {
	var objects []map[string]string
	for _, path := range []string{"/shells", "/shells/$reference", auth.ShellRecentChangesPattern, shellQueryRoute} {
		objects = append(objects, map[string]string{"ROUTE": path})
	}
	for _, id := range []string{shippedShellType, shippedShellBlocked, shippedShellKey, shippedShellBoth, shippedShellMissing} {
		for _, suffix := range []string{"", "/$reference", "/asset-information", "/submodel-refs"} {
			objects = append(objects, map[string]string{"ROUTE": fullShellPath(id) + suffix})
		}
	}
	return []any{map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "role"}}, "RIGHTS": []string{"READ"}, "ACCESS": "ALLOW"},
		"OBJECTS": objects, "FORMULA": formula,
	}, map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "role"}}, "RIGHTS": []string{"READ"}, "ACCESS": "ALLOW"},
		"OBJECTS": []map[string]string{{"IDENTIFIABLE": `$aas("` + shippedShellType + `")`}},
		"FORMULA": map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "role"}}, map[string]string{"$strVal": "editor"}}},
	}}
}

func newShippedShellAssetLegacyFixture(t *testing.T, issuer string, issue func(string, string, time.Time) string, stock []byte, seed func(*testing.T, *scopeFixture), extraOptions ...string) (*scopeFixture, []environmentReadClient) {
	t.Helper()
	f := newFixture(t)
	if seed != nil {
		seed(t, f)
	}
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	options := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=shipped-shell-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", stock), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + f.url.String()}
	options = append(options, extraOptions...)
	return f, []environmentReadClient{
		{base: startPolicyService(t, processBinary(t, "aasrepositoryservice"), options), issue: issue},
		{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), options), issue: issue},
	}
}

func storeShippedShellAssets(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, row := range []struct{ id, assetType, key string }{
		{shippedShellType, "viewer-visible", ""}, {shippedShellBlocked, "viewer-hidden", "OTHER_KEY"},
		{shippedShellKey, "viewer-hidden", "VIEWER_KEY"}, {shippedShellBoth, "viewer-visible", "VIEWER_KEY"},
	} {
		info := types.NewAssetInformation(types.AssetKindInstance)
		info.SetAssetType(&row.assetType)
		asset := types.NewSpecificAssetID("shared-name", "VIEWER_KEY")
		if row.key != "" {
			asset.SetExternalSubjectID(types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{
				types.NewKey(types.KeyTypesGlobalReference, row.key),
			}))
		}
		info.SetSpecificAssetIDs([]types.ISpecificAssetID{asset})
		shell := types.NewAssetAdministrationShell(row.id, info)
		admin := types.NewAdministrativeInformation()
		created, updated := "2026-03-01T10:00:00Z", "2026-03-01T11:00:00Z"
		admin.SetCreatedAt(&created)
		admin.SetUpdatedAt(&updated)
		shell.SetAdministration(admin)
		shell.SetSubmodels([]types.IReference{types.NewReference(types.ReferenceTypesModelReference,
			[]types.IKey{types.NewKey(types.KeyTypesSubmodel, shippedShellReference)})})
		persistShellFixture(t, f, shell)
	}
}

func checkShippedShellOwnership(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, suffix := range []string{"", "/$reference", "/asset-information", "/submodel-refs"} {
		for _, id := range []string{shippedShellType, shippedShellKey, shippedShellBoth} {
			path := fullShellPath(id) + suffix
			old := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
			got := guarded.request(t, "viewer", http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, old.Status, "%s %s", path, old.Body)
			require.Equal(t, old.Status, got.Status, "%s %s", path, got.Body)
			require.JSONEq(t, string(old.Body), string(got.Body), path)
		}
		for _, id := range []string{shippedShellBlocked, shippedShellMissing} {
			path := fullShellPath(id) + suffix
			for _, api := range []environmentReadClient{legacy, guarded} {
				denied := api.request(t, "viewer", http.MethodGet, path, nil, "")
				require.Equal(t, http.StatusNotFound, denied.Status, "%s %s", path, denied.Body)
				require.Empty(t, denied.Header.Get("ETag"))
			}
		}
	}
	checkShippedShellClaimsAndValidator(t, legacy, guarded)
}

func checkShippedShellClaimsAndValidator(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, api := range []environmentReadClient{legacy, guarded} {
		allowed := api.request(t, "editor", http.MethodGet, fullShellPath(shippedShellType), nil, "")
		require.Equal(t, http.StatusOK, allowed.Status, string(allowed.Body))
	}
	path := fullShellPath(shippedShellKey)
	for _, subject := range []string{"editor", "noRole", "nonStringViewer"} {
		old := legacy.request(t, subject, http.MethodGet, path, nil, "")
		denied := guarded.request(t, subject, http.MethodGet, path, nil, "")
		require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, old.Status, string(old.Body))
		require.Equal(t, old.Status, denied.Status, "%s %s", subject, denied.Body)
		require.Empty(t, denied.Header.Get("ETag"))
	}
	left := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
	right := guarded.request(t, "viewer", http.MethodGet, path, nil, "")
	tag := right.Header.Get("ETag")
	require.NotEmpty(t, tag)
	require.Equal(t, left.Header.Get("ETag"), tag)
	conditional := guarded.request(t, "viewer", http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, conditional.Status, string(conditional.Body))
	require.Equal(t, tag, conditional.Header.Get("ETag"))
}

func checkShippedShellAssetCollections(t *testing.T, api environmentReadClient, guarded bool) {
	t.Helper()
	allowed := []string{shippedShellType, shippedShellKey, shippedShellBoth}
	checkShippedShellAssetPage(t, api, allowed)
	query := func(ids []string, cursor string, want []string) {
		t.Helper()
		path := shellQueryRoute + "?limit=20"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(common.EncodeString(cursor))
		}
		answer := api.request(t, "viewer", http.MethodPost, path, []byte(shellQueryBody(t, ids, "")), "")
		assertIdentifierResponse(t, answer.Status, answer.Body, want, "")
	}
	query([]string{shippedShellType, shippedShellBlocked, shippedShellKey, shippedShellBoth}, "", allowed)
	query([]string{shippedShellKey, shippedShellBoth}, shippedShellType, allowed[1:])
	if guarded {
		for _, cursor := range []string{shippedShellBlocked, shippedShellMissing} {
			query(allowed, cursor, []string{})
			for _, path := range []string{"/shells", "/shells/$reference"} {
				page := shellDocumentCollectionResult(t, api, "viewer", path+"?cursor="+url.QueryEscape(common.EncodeString(cursor)))
				require.Empty(t, page.Result)
				require.Empty(t, page.PagingMetadata.Cursor)
			}
			recent := getShellRecentPage(t, api, "viewer", url.Values{"cursor": {common.EncodeString(cursor)}})
			require.Empty(t, recent.Result)
			require.Empty(t, recent.Metadata)
		}
	}
}

func checkShippedShellAssetPage(t *testing.T, api environmentReadClient, allowed []string) {
	t.Helper()
	page := shellDocumentCollectionResult(t, api, "viewer", "/shells?limit=2")
	var got []string
	for _, document := range page.Result {
		got = append(got, document["id"].(string))
	}
	require.Equal(t, allowed[:2], got)
	require.Equal(t, common.EncodeString(allowed[2]), page.PagingMetadata.Cursor)
	refs := shellDocumentCollectionResult(t, api, "viewer", "/shells/$reference?limit=2")
	got = nil
	for _, ref := range refs.Result {
		got = append(got, ref["keys"].([]any)[0].(map[string]any)["value"].(string))
	}
	require.Equal(t, allowed[:2], got)
	require.Equal(t, common.EncodeString(allowed[2]), refs.PagingMetadata.Cursor)
	recent := getShellRecentPage(t, api, "viewer", url.Values{"limit": {"20"}})
	got = nil
	for _, change := range recent.Result {
		got = append(got, change.ID)
	}
	require.Equal(t, allowed, got)
}

func assertShippedShellScopes(t *testing.T, f *scopeFixture, alpha *sql.DB, issuer string, readers []environmentReadClient) {
	t.Helper()
	grant := linkedResourceGrant(t, f, rebac.TypeAAS, shippedShellBlocked, issuer, "viewer")
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	for _, reader := range readers {
		result := reader.request(t, "viewer", http.MethodGet, fullShellPath(shippedShellBlocked), nil, "")
		require.Equal(t, http.StatusNotFound, result.Status, string(result.Body))
	}
	require.True(t, insertGrant(t, alpha, grant))
	for _, reader := range readers {
		result := reader.request(t, "viewer", http.MethodGet, fullShellPath(shippedShellBlocked), nil, "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	}
}
