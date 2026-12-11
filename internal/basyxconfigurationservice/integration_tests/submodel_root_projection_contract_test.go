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
	"slices"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const submodelRootProjectionKey = "urn:reference-page:shared"

func submodelRootProjectionRules() []map[string]any {
	paths := []string{"/submodels", "/submodels/$metadata"}
	for _, id := range submodelReferenceIDs {
		point := "/submodels/" + common.EncodeString(id)
		paths = append(paths, point, point+"/$metadata")
	}
	objects := make([]map[string]string, 0, len(paths))
	for _, path := range paths {
		objects = append(objects, map[string]string{"ROUTE": path})
	}
	masked := func(actor string) map[string]any {
		rule := elementReadTestRule(actor, "/submodels")
		rule["OBJECTS"] = objects
		rule["FILTERLIST"] = []map[string]any{
			{"FRAGMENT": "$sm#semanticId", "CONDITION": queryFieldEquals("$sm#semanticId.keys[].value", submodelRootProjectionKey)},
			{"FRAGMENT": "$sm#supplementalSemanticIds", "CONDITION": map[string]bool{"$boolean": false}},
		}
		return rule
	}
	overlap := elementReadTestRule("overlap", "/submodels")
	overlap["OBJECTS"] = objects
	return []map[string]any{masked("projected"), masked("overlap"), overlap}
}

func TestSubmodelRootSemanticProjectionThroughRestrictedServices(t *testing.T) {
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		seedSubmodelReferenceList(t, f)
	}
	issuer, issue := recorderTestIdentity(t)
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, submodelProjectionPolicy(t, submodelRootProjectionRules()))
	for _, part := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			binary := processBinary(t, part)
			client := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifySubmodelRootProjectionPoints(t, client)
			verifySubmodelRootProjectionPages(t, client)
		})
	}
}

func submodelProjectionEnvironments(t *testing.T, baseline, guarded *scopeFixture, issuer string, raw []byte) ([]string, []string) {
	t.Helper()
	require.NoError(t, guarded.executeFixture(t.Context(), guarded.db, "restrict_policy_follower"))
	require.NoError(t, guarded.executeFixture(t.Context(), guarded.db, "isolated_admin_publisher"))
	keys := guarded.installReadKeys(t, guarded.protected)
	scopes := guarded.split()
	scopes[0].StartupPublisher = guarded.alpha
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{guarded.reader}, []string{guarded.protected}, nil
	require.NoError(t, guarded.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(guarded.service(t, guarded.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "submodel-projection")
	require.NoError(t, err)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"ABAC_ENABLED=true", "REBAC_ENABLED=false", "ABAC_POLICY_SCOPE=alpha", "ABAC_MANAGEMENT_API_ENABLED=false",
		"BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	legacy := slices.Concat(env, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", raw), "POSTGRES_DSN=" + baseline.url.String()})
	candidate := slices.Concat(env, []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_POLICY_FILE_IMPORT=never",
		"POSTGRES_DSN=" + policyProcessDSN(guarded, guarded.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(guarded, guarded.protected),
		"RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[guarded.protected]))})
	return legacy, candidate
}

func submodelProjectionPolicy(t *testing.T, rules []map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return raw
}

type rootProjectionPair struct {
	legacy, guarded environmentReadClient
}

func (pair rootProjectionPair) get(t *testing.T, actor, path string) (testenv.HTTPResult, testenv.HTTPResult) {
	t.Helper()
	left := pair.legacy.request(t, actor, http.MethodGet, path, nil, "")
	right := pair.guarded.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, left.Status, string(left.Body))
	require.Equal(t, left.Status, right.Status, string(right.Body))
	require.JSONEq(t, string(left.Body), string(right.Body))
	return left, right
}

func verifySubmodelRootProjectionPoints(t *testing.T, client rootProjectionPair) {
	t.Helper()
	for _, representation := range []string{"", "/$metadata"} {
		for index, id := range submodelReferenceIDs[:2] {
			path := "/submodels/" + common.EncodeString(id) + representation
			baseline, res := client.get(t, "projected", path)
			require.NotEmpty(t, baseline.Header.Get("ETag"))
			require.NotEmpty(t, res.Header.Get("ETag"))
			var body map[string]any
			require.NoError(t, json.Unmarshal(res.Body, &body))
			assertSubmodelRootProjection(t, body, id, index == 0)
			baselineCached := client.legacy.request(t, "projected", http.MethodGet, path, nil, baseline.Header.Get("ETag"))
			cached := client.guarded.request(t, "projected", http.MethodGet, path, nil, res.Header.Get("ETag"))
			require.Equal(t, http.StatusNotModified, baselineCached.Status, string(baselineCached.Body))
			require.Equal(t, baselineCached.Status, cached.Status, string(cached.Body))
		}
	}
}

func verifySubmodelRootProjectionPages(t *testing.T, client rootProjectionPair) {
	t.Helper()
	for _, path := range []string{"/submodels", "/submodels/$metadata"} {
		_, response := client.get(t, "projected", path+"?limit=2")
		require.Empty(t, response.Header.Get("ETag"))
		var page fullPageResult
		require.NoError(t, json.Unmarshal(response.Body, &page))
		require.Len(t, page.Result, 2)
		for index, id := range submodelReferenceIDs[:2] {
			assertSubmodelRootProjection(t, page.Result[index], id, index == 0)
		}
		require.NotEmpty(t, page.Metadata["cursor"])
		params := url.Values{"semanticId": {encodedReferenceParameter(t, singlePageReference(submodelRootProjectionKey))}}
		_, filtered := client.get(t, "projected", path+"?"+params.Encode())
		var matches fullPageResult
		require.NoError(t, json.Unmarshal(filtered.Body, &matches))
		require.Len(t, matches.Result, 1)
		assertSubmodelRootProjection(t, matches.Result[0], submodelReferenceIDs[0], true)
	}
	_, visible := client.get(t, "overlap", "/submodels/"+common.EncodeString(submodelReferenceIDs[1]))
	var body map[string]any
	require.NoError(t, json.Unmarshal(visible.Body, &body))
	require.Contains(t, body, "semanticId")
	require.Contains(t, body, "supplementalSemanticIds")
}

func assertSubmodelRootProjection(t *testing.T, document map[string]any, id string, showSemantic bool) {
	t.Helper()
	require.Equal(t, id, document["id"])
	require.Contains(t, document, "idShort")
	require.NotContains(t, document, "supplementalSemanticIds")
	if !showSemantic {
		require.NotContains(t, document, "semanticId")
		return
	}
	expected, err := json.Marshal(singlePageReference(submodelRootProjectionKey))
	require.NoError(t, err)
	actual, err := json.Marshal(document["semanticId"])
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(actual))
}
