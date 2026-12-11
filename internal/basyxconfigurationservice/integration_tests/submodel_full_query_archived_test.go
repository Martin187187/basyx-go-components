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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const archivedQueryFixtures = "../../submodelrepository/query_integration_tests"

func readPinnedStockSubmodelPolicy(t *testing.T) []byte {
	t.Helper()
	policy := readArchivedQueryFixture(t, "security_env/access-rules.json")
	digest := sha256.Sum256(policy)
	require.Equal(t, "43366e836a189a61d8bdae6448bc5550e56667e760527a4eeb5ec3050a36174b", hex.EncodeToString(digest[:]))
	return policy
}

func TestStockSubmodelQueryProjectionArchive(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	seedArchivedQueryModel(t, "bodies/post/sophisticatedQuerySubmodel.json", legacy, guarded)
	seedArchivedQueryModel(t, "bodies/post/sub2.json", legacy, guarded)
	issuer, issue := stockSubmodelHistoryIdentity(t)
	policy := readPinnedStockSubmodelPolicy(t)
	legacyEnv, guardedEnv := submodelProjectionEnvironments(t, legacy, guarded, issuer, policy)
	signingEnv, signingKey := submodelSigningFixture(t)
	legacyEnv, guardedEnv = append(legacyEnv, signingEnv), append(guardedEnv, signingEnv)
	var suite []testenv.JSONSuiteStep
	require.NoError(t, json.Unmarshal(readArchivedQueryFixture(t, "it_config_query.json"), &suite))
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(service, func(t *testing.T) {
			binary := processBinary(t, service)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, legacyEnv), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, guardedEnv), issue: issue},
			}
			for _, engine := range []struct {
				name   string
				client environmentReadClient
			}{{"legacy", pair.legacy}, {"guarded", pair.guarded}} {
				t.Run(engine.name, func(t *testing.T) {
					checkStockSubmodelQueryProjectionArchive(t, engine.client, suite)
					verifyStockSubmodelIdentifierProjection(t, engine.client)
					verifyStockSubmodelHiddenSubtrees(t, engine.client)
				})
			}
			verifyStockSubmodelRoutes(t, pair, signingKey)
		})
	}
}

func verifyStockSubmodelRoutes(t *testing.T, pair rootProjectionPair, signingKey *rsa.PublicKey) {
	t.Helper()
	submodel := archivedWholeElementSubmodelPath(t)
	elements := submodel + "/submodel-elements"
	for _, actor := range []string{"admin", "userx", "usery", "usera"} {
		t.Run(actor, func(t *testing.T) {
			verifyWholeElementSubmodelViews(t, pair, actor, submodel)
			verifyWholeElementSignedSubmodels(t, pair, actor, submodel, signingKey)
			for _, suffix := range wholeElementPageSuffixes {
				pair.get(t, actor, elements+suffix)
				pair.get(t, actor, elements+"/InstanceId"+suffix)
			}
		})
	}
	verifyVisibleStockSubtrees(t, pair, elements)
	for _, client := range []environmentReadClient{pair.legacy, pair.guarded} {
		for _, suffix := range []string{"/$signed", "/$value/$signed"} {
			denied := client.request(t, "guest", http.MethodGet, submodel+suffix, nil, "")
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
			require.Empty(t, denied.Header.Get("ETag"))
		}
	}
}

func verifyStockSubmodelIdentifierProjection(t *testing.T, client environmentReadClient) {
	t.Helper()
	const selected = "YERPENDERPENDERP"
	for _, test := range []struct {
		actor, name string
		want        []string
	}{
		{"usera", "", []string{selected}},
		{"userx", "Identification", []string{selected}},
		{"usery", "OtherSubmodel", []string{}},
	} {
		body := resourceQueryBody(t, "$sm", []string{selected}, test.name)
		received := client.request(t, test.actor, http.MethodPost, fullQueryPath, []byte(body), "")
		assertIdentifierResponse(t, received.Status, received.Body, test.want, "")
	}
}

func TestProtectedSubmodelWholeElementPathsThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedArchivedQueryModel(t, "bodies/post/sophisticatedQuerySubmodel.json", fixture)
	}
	issuer, issue := recorderTestIdentity(t)
	submodel := archivedWholeElementSubmodelPath(t)
	legacyEnv, guardedEnv := submodelProjectionEnvironments(t, legacy, guarded, issuer,
		submodelProjectionPolicy(t, addressedWholeElementRules(t, submodel)))
	signingEnv, signingKey := submodelSigningFixture(t)
	legacyEnv, guardedEnv = append(legacyEnv, signingEnv), append(guardedEnv, signingEnv)
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(service, func(t *testing.T) {
			binary := processBinary(t, service)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, legacyEnv), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, guardedEnv), issue: issue},
			}
			verifyStockSubmodelHiddenSubtrees(t, pair.legacy)
			verifyStockSubmodelHiddenSubtrees(t, pair.guarded)
			for _, actor := range []string{"userx", "usera"} {
				verifyWholeElementSubmodelViews(t, pair, actor, submodel)
				verifyWholeElementSignedSubmodels(t, pair, actor, submodel, signingKey)
				pair.get(t, actor, submodel+"/submodel-elements/InstanceId")
			}
			verifyVisibleStockSubtrees(t, pair, submodel+"/submodel-elements")
			verifyWholeElementPages(t, pair, submodel+"/submodel-elements")
		})
	}
}

func submodelSigningFixture(t *testing.T) (string, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return "JWS_PRIVATEKEYPATH=" + privateFile(t, t.TempDir(), "submodel-signing.pem", keyPEM), &key.PublicKey
}

var wholeElementPageSuffixes = [...]string{"", "/$metadata", "/$value", "/$reference", "/$path"}

func addressedWholeElementRules(t *testing.T, submodel string) []map[string]any {
	t.Helper()
	filters := stockWholeElementFilters(t)
	elements := submodel + "/submodel-elements"
	rules := make([]map[string]any, 0, 2)
	for _, test := range stockHiddenSubtrees() {
		rule := elementReadTestRule(test.actor, submodel)
		require.NotEmpty(t, filters[test.actor])
		rule["FILTERLIST"] = filters[test.actor]
		objects := []map[string]string{{"ROUTE": "/submodels/$recent-changes"}, {"ROUTE": elements + "/InstanceId"},
			{"ROUTE": submodel + "/$signed"}, {"ROUTE": submodel + "/$value/$signed"}}
		for _, suffix := range wholeElementPageSuffixes {
			objects = append(objects, map[string]string{"ROUTE": "/submodels" + suffix},
				map[string]string{"ROUTE": submodel + suffix}, map[string]string{"ROUTE": elements + suffix})
			for _, member := range stockElementPaths() {
				objects = append(objects, map[string]string{"ROUTE": elements + "/" + member + suffix})
			}
		}
		rule["OBJECTS"] = objects
		rules = append(rules, rule)
	}
	return rules
}

func stockWholeElementFilters(t *testing.T) map[string][]json.RawMessage {
	t.Helper()
	var document struct {
		Policy struct {
			Rules []struct {
				Formula string            `json:"USEFORMULA"`
				Filters []json.RawMessage `json:"FILTERLIST"`
			} `json:"rules"`
		} `json:"AllAccessPermissionRules"`
	}
	require.NoError(t, json.Unmarshal(readArchivedQueryFixture(t, "security_env/access-rules.json"), &document))
	filters := make(map[string][]json.RawMessage)
	for _, rule := range document.Policy.Rules {
		if actor, found := strings.CutPrefix(rule.Formula, "is_"); found && len(rule.Filters) != 0 {
			filters[actor] = rule.Filters
		}
	}
	return filters
}

func verifyWholeElementSubmodelViews(t *testing.T, pair rootProjectionPair, actor, submodel string) {
	t.Helper()
	for _, suffix := range wholeElementPageSuffixes {
		pair.get(t, actor, "/submodels"+suffix)
		pair.get(t, actor, submodel+suffix)
	}
	pair.get(t, actor, "/submodels/$recent-changes")
}

func verifyWholeElementSignedSubmodels(t *testing.T, pair rootProjectionPair, actor, submodel string, key *rsa.PublicKey) {
	t.Helper()
	for _, suffix := range []string{"", "/$value"} {
		plain, _ := pair.get(t, actor, submodel+suffix)
		for _, client := range []environmentReadClient{pair.legacy, pair.guarded} {
			signed := client.request(t, actor, http.MethodGet, submodel+suffix+"/$signed", nil, "")
			require.Equal(t, http.StatusOK, signed.Status, string(signed.Body))
			compact := strings.Split(string(signed.Body), ".")
			require.Len(t, compact, 3)
			payload, err := base64.RawURLEncoding.DecodeString(compact[1])
			require.NoError(t, err)
			signature, err := base64.RawURLEncoding.DecodeString(compact[2])
			require.NoError(t, err)
			digest := sha256.Sum256([]byte(compact[0] + "." + compact[1]))
			require.NoError(t, rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature))
			require.JSONEq(t, string(plain.Body), string(payload))
		}
	}
}

type wholeElementPage struct {
	Paging struct {
		Cursor string `json:"cursor"`
	} `json:"paging_metadata"`
	Result []json.RawMessage `json:"result"`
}

func verifyWholeElementPages(t *testing.T, pair rootProjectionPair, elements string) {
	t.Helper()
	for _, test := range stockHiddenSubtrees() {
		for _, suffix := range wholeElementPageSuffixes {
			t.Run(test.actor+"/page"+suffix, func(t *testing.T) {
				path, limit := elements+suffix, 3
				if suffix == "/$path" {
					limit = 5
				}
				_, full := pair.get(t, test.actor, path+"?limit=20")
				want := decodeWholeElementPage(t, full)
				require.Len(t, want.Result, limit)
				require.NotContains(t, string(full.Body), test.root)
				verifyWholeElementPageContinuations(t, pair.guarded, test.actor, path, test.root, want.Result)
			})
		}
	}
}

func verifyWholeElementPageContinuations(t *testing.T, client environmentReadClient, actor, path, hidden string, want []json.RawMessage) {
	t.Helper()
	read := func(query string) wholeElementPage {
		return decodeWholeElementPage(t, client.request(t, actor, http.MethodGet, path+query, nil, ""))
	}
	first := read("?limit=2")
	require.Len(t, first.Result, 2)
	require.NotEmpty(t, first.Paging.Cursor)
	cursor, err := common.DecodeAPICursor(first.Paging.Cursor)
	require.NoError(t, err)
	require.NotContains(t, cursor, hidden)
	last := read("?limit=20&cursor=" + first.Paging.Cursor)
	require.Empty(t, last.Paging.Cursor)
	for index, item := range append(first.Result, last.Result...) {
		require.Less(t, index, len(want))
		require.JSONEq(t, string(want[index]), string(item))
	}
	require.Equal(t, len(want), len(first.Result)+len(last.Result))
	missingPage := read("?limit=2&cursor=" + common.EncodeString("MissingElement"))
	hiddenPage := read("?limit=2&cursor=" + common.EncodeString(hidden))
	require.Empty(t, missingPage.Result)
	require.Empty(t, missingPage.Paging.Cursor)
	require.Equal(t, missingPage, hiddenPage)
}

func decodeWholeElementPage(t *testing.T, response testenv.HTTPResult) wholeElementPage {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	var page wholeElementPage
	require.NoError(t, json.Unmarshal(response.Body, &page))
	return page
}

func stockHiddenSubtrees() []struct{ actor, root, child string } {
	return []struct{ actor, root, child string }{
		{"userx", "NewTestCollection", "NewTestCollection.CollectionProperty"},
		{"usera", "NewTestList", "NewTestList[0]"},
	}
}

func stockElementPaths() []string {
	var result []string
	for _, subtree := range stockHiddenSubtrees() {
		result = append(result, subtree.root, subtree.child)
	}
	return result
}

func verifyVisibleStockSubtrees(t *testing.T, pair rootProjectionPair, elements string) {
	t.Helper()
	for _, excluded := range stockHiddenSubtrees() {
		for _, member := range stockElementPaths() {
			if member == excluded.root || member == excluded.child {
				continue
			}
			for _, suffix := range wholeElementPageSuffixes {
				pair.get(t, excluded.actor, elements+"/"+member+suffix)
			}
		}
	}
}

func archivedWholeElementSubmodelPath(t *testing.T) string {
	t.Helper()
	var document struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(readArchivedQueryFixture(t, "bodies/post/sophisticatedQuerySubmodel.json"), &document))
	return "/submodels/" + common.EncodeString(document.ID)
}

func verifyStockSubmodelHiddenSubtrees(t *testing.T, client environmentReadClient) {
	t.Helper()
	submodel := archivedWholeElementSubmodelPath(t)
	elements := submodel + "/submodel-elements"
	for _, test := range stockHiddenSubtrees() {
		t.Run(test.actor+"/whole element filter", func(t *testing.T) {
			for _, path := range []string{test.root, test.child} {
				for _, suffix := range []string{"", "/$metadata", "/$value", "/$reference", "/$path"} {
					result := client.request(t, test.actor, http.MethodGet, elements+"/"+path+suffix, nil, "")
					require.Equal(t, http.StatusNotFound, result.Status, string(result.Body))
					require.Empty(t, result.Header.Get("ETag"))
				}
			}
			result := client.request(t, test.actor, http.MethodGet, submodel+"/$path", nil, "")
			require.Equal(t, http.StatusOK, result.Status, string(result.Body))
			var paths []string
			require.NoError(t, json.Unmarshal(result.Body, &paths))
			require.NotEmpty(t, paths)
			for _, path := range paths {
				require.NotEqual(t, test.root, path)
				require.False(t, strings.HasPrefix(path, test.root+".") || strings.HasPrefix(path, test.root+"["), path)
			}
		})
	}
}

func checkStockSubmodelQueryProjectionArchive(t *testing.T, client environmentReadClient, suite []testenv.JSONSuiteStep) {
	t.Helper()
	checked := 0
	for _, step := range suite {
		if !strings.HasPrefix(step.Context, "Security ") || step.ShouldMatch == "expected/sophisticatedQueryTests/empty_response.json" {
			continue
		}
		t.Run(step.Context, func(t *testing.T) {
			path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}")
			require.Contains(t, []string{"/submodels", fullQueryPath}, path)
			require.NotNil(t, step.Token)
			var body []byte
			if step.Data != "" {
				body = readArchivedQueryFixture(t, step.Data)
			}
			response := client.request(t, step.Token.User, step.Method, path, body, "")
			require.Equal(t, step.ExpectedStatus, response.Status, string(response.Body))
			requireArchivedQueryContents(t, readArchivedQueryFixture(t, step.ShouldMatch), response.Body)
		})
		checked++
	}
	require.Equal(t, 12, checked)
}

func TestArchivedFullSubmodelQueriesThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	baseline, guarded := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(subject, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "role": "admin", "exp": expiry.Unix()})
	}
	legacyEnv, guardedEnv := submodelProjectionEnvironments(t, baseline, guarded, issuer, archivedQueryAdminPolicy(t))
	peers := make(map[string]rootProjectionPair, 2)
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		binary := processBinary(t, service)
		peers[service] = rootProjectionPair{
			legacy:  environmentReadClient{base: startPolicyService(t, binary, legacyEnv), issue: issue},
			guarded: environmentReadClient{base: startPolicyService(t, binary, guardedEnv), issue: issue},
		}
	}

	var suite []testenv.JSONSuiteStep
	require.NoError(t, json.Unmarshal(readArchivedQueryFixture(t, "it_config_query.json"), &suite))
	seedArchivedQueryModel(t, "bodies/post/sophisticatedQuerySubmodel.json", baseline, guarded)
	requests := map[string]bool{
		"001_sm_id_contains_base.json":       true,
		"002_sm_id_contains_negative.json":   true,
		"008_sm_idshort_regex_true.json":     true,
		"005_sm_idshort_ne.json":             true,
		"036_not_false_inner.json":           true,
		"037_not_true_inner.json":            true,
		"003_sm_id_exact_runtime.json":       true,
		"004_sm_idshort_eq.json":             true,
		"009_sm_semantic_type_eq.json":       true,
		"010_sm_semantic_key0_value_eq.json": true,
		"045_filter_all_false.json":          true,
		"057.json":                           true,
		"058.json":                           true,
	}
	require.Equal(t, len(requests), compareArchivedQueryCases(t, suite, peers, requests))
	for _, part := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(part+"/caller projection on a single list position", func(t *testing.T) {
			verifyArchivedQueryCallerProjection(t, peers[part])
		})
	}

	// The separate supplemental-reference model was deleted before the final
	// admin query in the original suite. The two remaining seed models suffice.
	seedArchivedQueryModel(t, "bodies/post/sub2.json", baseline, guarded)
	finalRequests := map[string]bool{"security_true.json": true, "security_true_with_filter.json": true}
	require.Equal(t, len(finalRequests), compareArchivedQueryCases(t, suite, peers, finalRequests))
}

func verifyArchivedQueryCallerProjection(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	body := []byte(`{"$condition":{"$boolean":true},"$filters":[
		{"$fragment":"$sm#semanticId","$condition":{"$boolean":false}},
		{"$fragment":"$sme.NewTestList[0]#value","$condition":{"$boolean":false}}
	]}`)
	legacy := readFullSubmodelQuery(t, pair.legacy, "admin", "", body)
	guarded := readFullSubmodelQuery(t, pair.guarded, "admin", "", body)
	require.Equal(t, legacy, guarded)
	require.Len(t, guarded.Result, 1)
	require.NotContains(t, guarded.Result[0], "semanticId")
	members, ok := fullQueryElement(t, guarded.Result[0], "NewTestList")["value"].([]any)
	require.True(t, ok)
	require.GreaterOrEqual(t, len(members), 2)
	first, ok := members[0].(map[string]any)
	require.True(t, ok)
	require.NotContains(t, first, "value")
	second, ok := members[1].(map[string]any)
	require.True(t, ok)
	require.Contains(t, second, "value")
}

func archivedQueryAdminPolicy(t *testing.T) []byte {
	t.Helper()
	rule := map[string]any{
		"ACL": map[string]any{"ACCESS": "ALLOW", "RIGHTS": []string{"READ"},
			"ATTRIBUTES": []map[string]string{{"CLAIM": "role"}}},
		"OBJECTS": []map[string]string{{"ROUTE": fullQueryPath}},
		"FORMULA": map[string]any{"$eq": []any{
			map[string]any{"$attribute": map[string]string{"CLAIM": "role"}},
			map[string]string{"$strVal": "admin"},
		}},
	}
	return submodelProjectionPolicy(t, []map[string]any{rule})
}

func readArchivedQueryFixture(t *testing.T, name string) []byte {
	t.Helper()
	fixtures, err := os.OpenRoot(archivedQueryFixtures)
	require.NoError(t, err)
	defer func() { _ = fixtures.Close() }()
	data, err := fixtures.ReadFile(name)
	require.NoError(t, err)
	return data
}

func seedArchivedQueryModel(t *testing.T, name string, fixtures ...*scopeFixture) {
	t.Helper()
	for _, fixture := range fixtures {
		var document map[string]any
		require.NoError(t, json.Unmarshal(readArchivedQueryFixture(t, name), &document))
		model, err := jsonization.SubmodelFromJsonable(document)
		require.NoError(t, err)
		storeMetadataFixture(t, fixture, model)
	}
}

func compareArchivedQueryCases(t *testing.T, suite []testenv.JSONSuiteStep, peers map[string]rootProjectionPair, requests map[string]bool) int {
	t.Helper()
	matched := 0
	for _, step := range suite {
		if !requests[filepath.Base(step.Data)] || step.Token == nil || step.Token.User != "admin" {
			continue
		}
		require.Equal(t, http.MethodPost, step.Method)
		require.Equal(t, "{{BASYX_IT_API_URL}}"+fullQueryPath, step.Endpoint)
		body := readArchivedQueryFixture(t, step.Data)
		expected := readArchivedQueryFixture(t, step.ShouldMatch)
		for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
			t.Run(service+"/"+step.Context, func(t *testing.T) {
				compareArchivedQueryResponse(t, peers[service], step.ExpectedStatus, body, expected)
			})
		}
		matched++
	}
	return matched
}

func compareArchivedQueryResponse(t *testing.T, peers rootProjectionPair, status int, body, expected []byte) {
	t.Helper()
	legacy := peers.legacy.request(t, "admin", http.MethodPost, fullQueryPath, body, "")
	candidate := peers.guarded.request(t, "admin", http.MethodPost, fullQueryPath, body, "")
	require.Equal(t, status, legacy.Status, string(legacy.Body))
	require.Equal(t, status, candidate.Status, string(candidate.Body))
	requireArchivedQueryContents(t, expected, legacy.Body)
	require.JSONEq(t, string(legacy.Body), string(candidate.Body))
	require.Equal(t, legacy.Header.Get("ETag"), candidate.Header.Get("ETag"))
}

func requireArchivedQueryContents(t *testing.T, expected, actual []byte) {
	t.Helper()
	var snapshot, response map[string]any
	require.NoError(t, json.Unmarshal(expected, &snapshot))
	require.NoError(t, json.Unmarshal(actual, &response))
	want, ok := snapshot["result"].([]any)
	require.True(t, ok)
	got, ok := response["result"].([]any)
	require.True(t, ok)
	// The archived database and the native C-locale lane can order root IDs differently.
	require.ElementsMatch(t, want, got)
	delete(snapshot, "result")
	delete(response, "result")
	require.Equal(t, snapshot, response)
}
