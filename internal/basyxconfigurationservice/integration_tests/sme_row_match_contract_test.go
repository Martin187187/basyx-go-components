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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func storeRowMatchModel(t *testing.T, f *scopeFixture, raw []byte) string {
	t.Helper()
	var model map[string]any
	require.NoError(t, json.Unmarshal(raw, &model))
	sm, err := jsonization.SubmodelFromJsonable(model)
	require.NoError(t, err)
	storeMetadataFixture(t, f, sm)
	return sm.ID()
}

func TestShippedSMEMatchReadPolicies(t *testing.T) {
	f := newFixture(t)
	const fixtureDir = "../../submodelrepository/security_filter_tests/"
	readFile := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(name) // #nosec G304 -- The callers name fixed checked-in policy and Submodel fixtures.
		require.NoError(t, err)
		return raw
	}
	id := storeRowMatchModel(t, f, []byte(`{"id":"urn:test:sme-match:public","idShort":"public","modelType":"Submodel","submodelElements":[
      {"idShort":"Group","modelType":"SubmodelElementCollection","value":[
        {"idShort":"open","modelType":"Property","valueType":"xs:string","value":"allowed"},
        {"idShort":"secret","modelType":"SubmodelElementCollection","value":[
          {"idShort":"open","modelType":"Property","valueType":"xs:string","value":"invisible"}]}]}]}`))
	nameplate := storeRowMatchModel(t, f, readFile(fixtureDir+"bodies/nameplate.json"))
	deep := storeRowMatchModel(t, f, readFile(fixtureDir+"bodies/deep_path_filter.json"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	opaque := auth.Claims{"sub": "someone", "role": "viewer", "iss": "collection-test"}
	editor := auth.Claims{"sub": "editor", "role": "editor", "clear": 1, "iss": "collection-test"}
	admin := auth.Claims{"sub": "admin", "role": "admin", "clear": 10, "iss": "collection-test"}
	publish := func(file string) {
		t.Helper()
		_, err := publisher.ImportPolicyAndActivate(t.Context(), readFile(file), "shipped-row-match")
		require.NoError(t, err)
	}
	check := func(id, path string, claims auth.Claims, status int) {
		t.Helper()
		assertClaimReadParity(ctx, t, elementMatchPath(id, path), claims, status, legacy, guarded)
	}
	publish("../../../examples/BaSyxReBACExample/security_env/access-rules.json")
	check(id, "Group", editor, 200)
	check(id, "Group.open", editor, 200)
	check(id, "Group.secret.open", editor, 404)
	check(id, "Missing", editor, 404)
	check(id, "Group.secret.open", admin, 200)
	check(id, "Group.open", opaque, 403)
	check(id, "Group/$metadata", editor, 200)
	check(id, "Group/$value", editor, 200)
	check(id, "Group.open/$metadata", editor, 200)
	check(id, "Group.secret.open/$value", editor, 404)
	assertMatchReadRepresentations(ctx, t, legacy, guarded, id, "Group", editor, true)
	var rules struct {
		AllAccessPermissionRules map[string]any
	}
	require.NoError(t, json.Unmarshal(readFile("../../../examples/BaSyxReBACExample/security_env/access-rules.json"), &rules))
	existing := rules.AllAccessPermissionRules["rules"].([]any)
	filter := map[string]any{"FRAGMENT": "$sme", "MATCH": true, "CONDITION": map[string]any{"$ne": []map[string]string{{"$field": "$sme#idShort"}, {"$strVal": "Group"}}}}
	rules.AllAccessPermissionRules["rules"] = append(existing, map[string]any{"USEACL": "role_read", "USEOBJECTS": []string{"submodel_read_routes"}, "USEFORMULA": "editor_public_submodels", "FILTER": filter})
	multiple, err := json.Marshal(rules)
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), multiple, "one-read-rule-through-ancestry")
	require.NoError(t, err)
	check(id, "Group.open", editor, 200)
	for _, path := range []string{"Group.secret", "Group.secret.open"} {
		request := httptest.NewRequestWithContext(context.WithValue(ctx, auth.ClaimsKey, editor), http.MethodGet, elementMatchPath(id, path), nil)
		old, current := httptest.NewRecorder(), httptest.NewRecorder()
		legacy.ServeHTTP(old, request.Clone(request.Context()))
		guarded.ServeHTTP(current, request)
		require.Equal(t, http.StatusOK, old.Code, old.Body.String())
		require.Equal(t, http.StatusNotFound, current.Code, current.Body.String())
	}
	publish(fixtureDir + "security_env/access-rules.json")
	check(nameplate, "ManufacturerProductRoot", opaque, 200)
	check(nameplate, "WithoutSemanticId", opaque, 404)
	check(nameplate, "ZRestrictedContainer.NestedManufacturerProductRoot", opaque, 404)
	check(nameplate, "ARestricted", editor, 200)
	check(deep, "VisibleContainer", opaque, 200)
	check(deep, "VisibleContainer.HiddenChild.VisibleGrandchild", opaque, 404)
	check(deep, "VisibleContainer.HiddenChild.VisibleGrandchild", admin, 200)
	assertMatchReadRepresentations(ctx, t, legacy, guarded, nameplate, "ManufacturerProductRoot", editor, false)
	var valid bool
	scoped := dialect.Select(goqu.Func("basyx_enforcement.compile_sme_match", `[{"FRAGMENT":"$sme","MATCH":true,"CONDITION":{"$ne":[{"$field":"$sme#value"},{"$strVal":"s"}]}}]`).IsNull())
	require.NoError(t, readRow(t, f.db, scoped, &valid))
	require.True(t, valid)
}

func elementMatchPath(id, path string) string {
	return "/submodels/" + common.EncodeString(id) + "/submodel-elements/" + path
}

func assertMatchReadRepresentations(ctx context.Context, t *testing.T, legacy, guarded http.Handler, id, element string, claims auth.Claims, fullForest bool) {
	t.Helper()
	ctx = context.WithValue(ctx, auth.ClaimsKey, claims)
	root := "/submodels/" + common.EncodeString(id)
	check := func(method, path string, body []byte, expected int) {
		t.Helper()
		serve := func(handler http.Handler) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			return response
		}
		want, got := serve(legacy), serve(guarded)
		require.Equal(t, http.StatusOK, want.Code, "%s: %s", path, want.Body.String())
		require.Equal(t, expected, got.Code, "%s: %s", path, got.Body.String())
		if expected == http.StatusOK {
			require.JSONEq(t, want.Body.String(), got.Body.String())
		} else {
			require.Empty(t, got.Header().Get("ETag"))
		}
	}
	for _, projection := range []string{"", "/$metadata", "/$value", "/$path", "/$reference"} {
		expected := http.StatusServiceUnavailable
		if fullForest && projection == "" {
			expected = http.StatusOK
		}
		check(http.MethodGet, root+projection, nil, expected)
		check(http.MethodGet, "/submodels"+projection+"?limit=1", nil, expected)
	}
	for _, projection := range []string{"/$reference", "/$path"} {
		check(http.MethodGet, elementMatchPath(id, element)+projection, nil, http.StatusServiceUnavailable)
	}
	check(http.MethodGet, root+"/submodel-elements/$path", nil, http.StatusServiceUnavailable)
	query, err := json.Marshal(map[string]any{"$select": "id", "$condition": map[string]any{"$eq": []map[string]string{{"$field": "$sm#id"}, {"$strVal": id}}}})
	require.NoError(t, err)
	check(http.MethodPost, "/query/submodels?limit=1", query, http.StatusServiceUnavailable)
}

func TestShippedSMEMatchDPPReadScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, file string
		want       int
	}{
		{"submodel_routes", "../../../examples/BaSyxReBACExample/security_env/access-rules.json", http.StatusOK},
		{"wildcard_route", "../../submodelrepository/security_filter_tests/security_env/access-rules.json", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSMEMatchDPPRoutes(t, tc.file, tc.want) })
	}
}

func checkSMEMatchDPPRoutes(t *testing.T, name string, status int) {
	t.Helper()
	const modelID, product = "urn:fixture:match:passport", "urn:fixture:match:product"
	reference, candidate := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{reference, candidate} {
		t.Run("seed", func(t *testing.T) {
			server := startPolicyService(t, processBinary(t, "dppapiservice"), []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String()})
			seedSinglePassport(t, server, modelID, product, false)
		})
	}
	file, err := filepath.Abs(name)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, candidate.executeFixture(t.Context(), candidate.db, "restrict_policy_follower"))
	key := candidate.installSigningKey(t, candidate.protected)
	scopes := []scope{{Name: "joint", Logins: []string{candidate.alpha}, Controllers: []string{candidate.reader}, DPPReaders: []string{candidate.protected}, DPPPolicyFile: file, StartupPublisher: candidate.alpha}}
	require.NoError(t, candidate.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	issuer, sign := testTokenIssuer(t)
	legacy, guarded := startDPPLookupPair(t, reference, candidate, dir, file, issuer, key, false)
	token := sign(map[string]any{"iss": issuer, "aud": "passport", "sub": "admin", "role": "admin", "clear": 12, "exp": time.Now().Add(time.Hour).Unix()})
	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodGet, "/v1/dpps/" + modelID, nil},
		{http.MethodGet, "/v1/dppsByProductId/" + product, nil},
		{http.MethodPost, "/v1/dppsByProductIds", []byte(`{"productIds":["urn:fixture:match:product"]}`)},
	} {
		headers := map[string]string{"Authorization": "Bearer " + token}
		want := testenv.DoHTTP(t, tc.method, legacy+tc.path, tc.body, headers)
		got := testenv.DoHTTP(t, tc.method, guarded+tc.path, tc.body, headers)
		require.Equal(t, http.StatusOK, want.Status, string(want.Body))
		require.Equal(t, status, got.Status, string(got.Body))
		if status == http.StatusOK {
			require.JSONEq(t, string(want.Body), string(got.Body))
			require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
		} else {
			require.Empty(t, got.Header.Get("ETag"))
			require.NotContains(t, string(got.Body), modelID)
		}
	}
}
