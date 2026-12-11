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
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	ownedMatchFixture        = "../../../internal/aasregistry/security_match_tests/"
	ownedMatchArchiveDenied  = "https://example.org/A"
	ownedMatchArchiveVisible = "https://example.org/B"
	ownedMatchOther          = "urn:fixture:owned-descriptor-match:other"
	ownedMatchVisible        = "urn:fixture:owned-descriptor-match:visible"
	ownedMatchChild          = "urn:fixture:owned-descriptor-match:child"
	ownedMatchMissing        = "urn:fixture:owned-descriptor-match:missing"
)

func TestStockShellDescriptorSameAssetMatch(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedOwnedMatchDescriptors(t, fixture)
	}
	policy := readOwnedMatchPolicyFixture(t, "security_env/access-rules.json")
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": actor, "exp": expiry.Unix()})
	}
	_, publisher, protected := semanticDescriptorReadEnvironment(t, guarded, issuer)
	active, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-shell-descriptor-asset-match")
	require.NoError(t, err)
	verifyOwnedMatchCompiledProfile(t, guarded, active.VersionID)
	verifyUnqualifiedOwnedAssetMatch(t, publisher)
	normal := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	for _, service := range []string{"aasregistryservice", "digitaltwinregistryservice", "aasenvironmentservice"} {
		t.Run(service, func(t *testing.T) {
			binary := processBinary(t, service)
			first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
			verifyOwnedMatchPoints(t, first, second, service == "aasregistryservice")
			verifyOwnedMatchPages(t, first, second)
			verifyOwnedMatchChildren(t, first, second)
			verifyOwnedMatchQueryScope(t, first)
			verifyOwnedMatchQueryScope(t, second)
		})
	}
}

func verifyOwnedMatchCompiledProfile(t *testing.T, f *scopeFixture, version int64) {
	t.Helper()
	formula := goqu.C("formula")
	match := goqu.Func("jsonb_path_exists", formula, goqu.Cast(goqu.V(`$."$and"[*]."$match"`), "jsonpath"))
	profile := dialect.From("basyx_enforcement.compiled_rule").Where(
		goqu.C("scope_name").Eq("alpha"), goqu.C("version_id").Eq(version), match,
	).Select(goqu.Func("to_json", goqu.C("routes")), goqu.Func("to_json", goqu.C("rights")), goqu.C("filters"))
	query, args, err := profile.Prepared(true).ToSQL()
	require.NoError(t, err)
	var routes, rights, filters []byte
	require.NoError(t, f.db.QueryRowContext(t.Context(), query, args...).Scan(&routes, &rights, &filters))
	require.JSONEq(t, `["READ"]`, string(rights))
	require.JSONEq(t, `[]`, string(filters))
	require.JSONEq(t, `["^/shell-descriptors$", "^/shell-descriptors/(?:%2F|%25|[^%/])+$",
		"^/shell-descriptors/(?:%2F|%25|[^%/])+/submodel-descriptors$",
		"^/shell-descriptors/(?:%2F|%25|[^%/])+/submodel-descriptors/(?:%2F|%25|[^%/])+$"]`, string(routes))
}

type ownedMatchArchiveRequest struct {
	Context string `json:"context"`
	Method  string `json:"method"`
	URL     string `json:"endpoint"`
	Body    string `json:"data"`
	Want    string `json:"shouldMatch"`
	Status  int    `json:"expectedStatus"`
	Token   struct {
		User string `json:"user"`
	} `json:"token"`
}

func TestStockShellDescriptorSameAssetMatchOrdinaryArchive(t *testing.T) {
	t.Parallel()
	var replay []ownedMatchArchiveRequest
	require.NoError(t, json.Unmarshal(readOwnedMatchPolicyFixture(t, "it_config.json"), &replay))
	require.Len(t, replay, 5)
	policy := readOwnedMatchPolicyFixture(t, "security_env/access-rules.json")
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": actor, "exp": expiry.Unix()})
	}
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	options := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off",
		"ABAC_POLICY_SCOPE=archived-registry-match", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	for _, service := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(service, func(t *testing.T) {
			legacy, guarded := newFixture(t), newFixture(t)
			_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
			active, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-shell-descriptor-archived-create")
			require.NoError(t, err)
			verifyOwnedMatchCompiledProfile(t, guarded, active.VersionID)
			env := slices.Concat(options, []string{"POSTGRES_DSN=" + legacy.url.String()})
			binary := processBinary(t, service)
			first := environmentReadClient{base: startPolicyService(t, binary, env), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
			verifyOwnedMatchArchive(t, first, second, replay, service == "digitaltwinregistryservice")
			verifyOwnedMatchPostBoundaries(t, first, second)
			if service != "aasregistryservice" {
				for _, f := range []*scopeFixture{legacy, guarded} {
					root := readRootDescriptorIdentity(t, f, ownedMatchArchiveVisible)
					entry := readRootDiscoveryIdentity(t, f, ownedMatchArchiveVisible)
					assertIntegratedDescriptorLinks(t, f, root.id, entry.id, 1)
				}
			}
			if service == "digitaltwinregistryservice" {
				verifyDTRDescriptorCreateState(t, legacy, first)
				verifyDTRDescriptorCreateState(t, guarded, second)
			}
			verifyOwnedMatchQueryScope(t, first)
			verifyOwnedMatchQueryScope(t, second)
		})
	}
}

func verifyOwnedMatchArchive(t *testing.T, legacy, guarded environmentReadClient, replay []ownedMatchArchiveRequest, dated bool) {
	t.Helper()
	actors := map[string]string{"admin": "admin", "usera": "viewer"}
	for _, step := range replay {
		t.Run(step.Context, func(t *testing.T) {
			path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}")
			require.True(t, ok, step.URL)
			actor, ok := actors[step.Token.User]
			require.True(t, ok, step.Token.User)
			var body []byte
			if step.Body != "" {
				body = readOwnedMatchPolicyFixture(t, step.Body)
			}
			first := legacy.request(t, actor, step.Method, path, body, "")
			second := guarded.request(t, actor, step.Method, path, body, "")
			require.Equal(t, step.Status, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			switch step.Status {
			case http.StatusCreated:
				checkOwnedMatchCreateResponse(t, legacy, guarded, body, first, second, dated)
			case http.StatusNotFound:
				require.Empty(t, first.Header.Get("ETag"))
				require.Empty(t, second.Header.Get("ETag"))
			case http.StatusOK:
				want := readOwnedMatchPolicyFixture(t, step.Want)
				compareOwnedMatchArchiveBody(t, want, first.Body, dated)
				compareOwnedMatchArchiveBody(t, want, second.Body, dated)
			}
		})
	}
}

func checkOwnedMatchCreateResponse(t *testing.T, legacy, guarded environmentReadClient, requested []byte, first, second testenv.HTTPResult, dated bool) {
	t.Helper()
	var input struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(requested, &input))
	path := ownedMatchRoute(input.ID)
	for _, pair := range []struct {
		api    environmentReadClient
		result testenv.HTTPResult
	}{{legacy, first}, {guarded, second}} {
		compareOwnedMatchArchiveBody(t, requested, pair.result.Body, dated)
		location, err := url.Parse(pair.result.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, path, location.Path)
		createdTag := pair.result.Header.Get("ETag")
		require.NotEmpty(t, createdTag)
		stored := pair.api.request(t, "admin", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
		require.Equal(t, ownedMatchCanonicalDates(t, pair.result.Body), ownedMatchCanonicalDates(t, stored.Body))
		tag := stored.Header.Get("ETag")
		require.True(t, strings.HasPrefix(tag, strings.TrimSuffix(createdTag, `"`)+"-"), tag)
		cached := pair.api.request(t, "admin", http.MethodGet, path, nil, tag)
		require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
		require.Equal(t, tag, cached.Header.Get("ETag"))
	}
}

func verifyOwnedMatchPostBoundaries(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	body := readOwnedMatchPolicyFixture(t, "postBody/simple_aas_B.json")
	var proposed map[string]any
	require.NoError(t, json.Unmarshal(body, &proposed))
	proposed["id"] = ownedMatchMissing
	newBody, err := json.Marshal(proposed)
	require.NoError(t, err)
	for _, api := range []environmentReadClient{legacy, guarded} {
		path := ownedMatchRoute(ownedMatchArchiveVisible)
		before := api.request(t, "admin", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, before.Status, string(before.Body))
		conflict := api.request(t, "admin", http.MethodPost, "/shell-descriptors", body, "")
		require.Equal(t, http.StatusConflict, conflict.Status, string(conflict.Body))
		for _, candidate := range [][]byte{body, newBody} {
			denied := api.request(t, "viewer", http.MethodPost, "/shell-descriptors", candidate, "")
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
			require.Empty(t, denied.Header.Get("ETag"))
		}
		stable := api.request(t, "admin", http.MethodGet, path, nil, before.Header.Get("ETag"))
		require.Equal(t, http.StatusNotModified, stable.Status, string(stable.Body))
		missing := api.request(t, "admin", http.MethodGet, ownedMatchRoute(ownedMatchMissing), nil, "")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	}
}

func compareOwnedMatchArchiveBody(t *testing.T, expected, actual []byte, dated bool) {
	t.Helper()
	if !dated {
		require.JSONEq(t, string(expected), string(actual))
		return
	}
	var document map[string]any
	require.NoError(t, json.Unmarshal(actual, &document))
	removeDate := func(record map[string]any) {
		value, ok := record["createdAt"].(string)
		require.True(t, ok, record)
		_, err := time.Parse(time.RFC3339Nano, value)
		require.NoError(t, err)
		delete(record, "createdAt")
	}
	if results, ok := document["result"].([]any); ok {
		for _, item := range results {
			removeDate(item.(map[string]any))
		}
	} else {
		removeDate(document)
	}
	comparison, err := json.Marshal(document)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(comparison))
}

func ownedMatchCanonicalDates(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(body, &document))
	normalize := func(record map[string]any) {
		if raw, present := record["createdAt"]; present {
			value, ok := raw.(string)
			require.True(t, ok, raw)
			instant, err := time.Parse(time.RFC3339Nano, value)
			require.NoError(t, err)
			record["createdAt"] = instant.UTC().Format(time.RFC3339Nano)
		}
	}
	if result, paged := document["result"].([]any); paged {
		for _, item := range result {
			if record, ok := item.(map[string]any); ok {
				normalize(record)
			}
		}
	} else {
		normalize(document)
	}
	return document
}

func verifyOwnedMatchQueryScope(t *testing.T, api environmentReadClient) {
	t.Helper()
	body, err := os.ReadFile("../../aasregistry/query_integration_tests/postBody/query_shells_with_filters.json")
	require.NoError(t, err)
	for _, actor := range []string{"admin", "viewer"} {
		response := api.request(t, actor, http.MethodPost, "/query/shell-descriptors", body, "")
		require.Equal(t, http.StatusForbidden, response.Status, string(response.Body))
		require.Empty(t, response.Header.Get("ETag"))
	}
}

func verifyUnqualifiedOwnedAssetMatch(t *testing.T, publisher *abacpolicy.Repository) {
	t.Helper()
	role := map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "role"}}, map[string]string{"$strVal": "viewer"}}}
	pair := map[string]any{"$match": []any{queryFieldEquals("$aasdesc#specificAssetIds[].name", "Banane"), queryFieldEquals("$aasdesc#specificAssetIds[].value", "248795")}}
	key := queryFieldEquals(shellDescriptorSubjectField, "WRITTEN_BY_Y")
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"mixed-object", func(rule map[string]any) {
			rule["OBJECTS"] = []map[string]string{{"DESCRIPTOR": `$aasdesc("*")`}, {"ROUTE": "/lookup/shells"}}
		}},
		{"unbound-subject-key", func(rule map[string]any) { rule["FORMULA"] = map[string]any{"$and": []any{role, pair}} }},
		{"masked-asset-match", func(rule map[string]any) {
			rule["FILTER"] = map[string]any{"FRAGMENT": "$aasdesc#idShort", "CONDITION": map[string]bool{"$boolean": false}}
		}},
		{"write-right", func(rule map[string]any) { rule["ACL"].(map[string]any)["RIGHTS"] = []string{"READ", "UPDATE"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := wildcardDescriptorRule()
			rule["FORMULA"] = map[string]any{"$and": []any{role, pair, key}}
			tc.edit(rule)
			_, err := publisher.ImportPolicyAndActivate(t.Context(), wildcardDescriptorPolicy(t, rule), tc.name)
			require.ErrorContains(t, err, "ENFORCEMENT-POLICY-")
		})
	}
}

func readOwnedMatchPolicyFixture(t *testing.T, path string) []byte {
	t.Helper()
	archive, err := os.OpenRoot(ownedMatchFixture)
	require.NoError(t, err)
	defer func() { _ = archive.Close() }()
	data, err := archive.ReadFile(path)
	require.NoError(t, err)
	return data
}

func seedOwnedMatchDescriptors(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := descriptors.WithAllowAASDescriptorCreatedAtOverride(common.ContextWithConfig(t.Context(), &common.Config{}))
	created := time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)
	for _, file := range []string{"postBody/simple_aas_A.json", "postBody/simple_aas_B.json"} {
		var value model.AssetAdministrationShellDescriptor
		require.NoError(t, value.UnmarshalJSON(readOwnedMatchPolicyFixture(t, file)))
		value.CreatedAt = &created
		err := insertShellDescriptorFixture(ctx, f.db, value)
		require.NoError(t, err)
	}
	for _, id := range []string{ownedMatchOther, ownedMatchVisible} {
		var value model.AssetAdministrationShellDescriptor
		require.NoError(t, value.UnmarshalJSON([]byte(shellPointDocument)))
		value.Id, value.CreatedAt = id, &created
		value.SubmodelDescriptors[0].Id = ownedMatchChild
		value.SpecificAssetIds = []types.ISpecificAssetID{discoveryAsset("Banane", "248795", "WRITTEN_BY_X")}
		if id == ownedMatchVisible {
			value.SpecificAssetIds = append(value.SpecificAssetIds, discoveryAsset("SeparateAsset", "separate", "WRITTEN_BY_Y"))
		}
		err := insertShellDescriptorFixture(ctx, f.db, value)
		require.NoError(t, err)
	}
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, ownedMatchOther,
		[]types.ISpecificAssetID{discoveryAsset("SeparateDiscoveryAsset", "separate", "WRITTEN_BY_Y")}))
}

func ownedMatchRoute(id string) string {
	return "/shell-descriptors/" + common.EncodeString(id)
}

func verifyOwnedMatchPoints(t *testing.T, legacy, guarded environmentReadClient, checkArchive bool) {
	t.Helper()
	for _, id := range []string{ownedMatchArchiveDenied, ownedMatchOther, ownedMatchMissing} {
		for _, client := range []environmentReadClient{legacy, guarded} {
			response := client.request(t, "viewer", http.MethodGet, ownedMatchRoute(id), nil, "")
			require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
			require.Empty(t, response.Header.Get("ETag"))
		}
	}
	for _, id := range []string{ownedMatchArchiveVisible, ownedMatchVisible} {
		path := ownedMatchRoute(id)
		want := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, want.Status, string(want.Body))
		if checkArchive && id == ownedMatchArchiveVisible {
			require.JSONEq(t, string(readOwnedMatchPolicyFixture(t, "expected/expectedShellBUserA.json")), string(want.Body))
		}
		verifyShellPointResponse(t, guarded, "viewer", path, want.Body)
	}
}

func verifyOwnedMatchPages(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, path := range []string{"/shell-descriptors", "/shell-descriptors?limit=1", "/shell-descriptors?cursor=" + common.EncodeString(ownedMatchVisible)} {
		want := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, want.Status, string(want.Body))
		got := guarded.request(t, "viewer", http.MethodGet, path, nil, "")
		require.Equal(t, want.Status, got.Status, string(got.Body))
		require.Equal(t, ownedMatchCanonicalDates(t, want.Body), ownedMatchCanonicalDates(t, got.Body))
	}
	full := guarded.request(t, "viewer", http.MethodGet, "/shell-descriptors", nil, "")
	require.Equal(t, []string{ownedMatchArchiveVisible, ownedMatchVisible}, wildcardDescriptorResultIDs(t, full.Body))
	for _, id := range []string{ownedMatchArchiveDenied, ownedMatchOther, ownedMatchMissing} {
		page := guarded.request(t, "viewer", http.MethodGet, "/shell-descriptors?cursor="+common.EncodeString(id), nil, "")
		require.Equal(t, http.StatusOK, page.Status, string(page.Body))
		assertShellDescriptorPage(t, page.Body, []string{}, "")
	}
}

func verifyOwnedMatchChildren(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	child := "/submodel-descriptors/" + common.EncodeString(ownedMatchChild)
	for _, suffix := range []string{"/submodel-descriptors", child} {
		path := ownedMatchRoute(ownedMatchVisible) + suffix
		want := legacy.request(t, "viewer", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, want.Status, string(want.Body))
		verifyShellPointResponse(t, guarded, "viewer", path, want.Body)
		for _, id := range []string{ownedMatchOther, ownedMatchMissing} {
			response := guarded.request(t, "viewer", http.MethodGet, ownedMatchRoute(id)+suffix, nil, "")
			require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
			require.Empty(t, response.Header.Get("ETag"))
		}
	}
}
