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
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func TestStockRegistryEmbeddedSupplementalArchive(t *testing.T) {
	t.Parallel()
	issuer, issue := registrySupplementalTestIdentity(t)
	policy := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"security_env/access-rules.json")
	for _, service := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(service, func(t *testing.T) {
			legacy, guarded := registrySupplementalClients(t, service, policy, issuer, issue)
			verifyRegistrySupplementalArchive(t, legacy, guarded, service == "digitaltwinregistryservice")
			verifyRegistrySupplementalFirstKey(t, legacy, guarded)
		})
	}
}

func registrySupplementalTestIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "role": actor, "sub": actor, "exp": expiry.Unix()})
	}
}

func registrySupplementalClients(t *testing.T, service string, policy []byte, issuer string, issue func(string, string, time.Time) string) (environmentReadClient, environmentReadClient) {
	t.Helper()
	legacy, guarded := newFixture(t), newFixture(t)
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-registry-exact-supplemental")
	require.NoError(t, err)
	normal := append(append([]string{}, protected...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
	binary := processBinary(t, service)
	return environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
		environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
}

func verifyRegistrySupplementalArchive(t *testing.T, legacy, guarded environmentReadClient, dated bool) {
	t.Helper()
	var replay []ownedMatchArchiveRequest
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"it_config.json"), &replay))
	require.Len(t, replay, 28)
	actors := map[string]string{"admin": "admin", "usera": "viewer", "userx": "editor"}
	for _, step := range replay {
		t.Run(step.Context, func(t *testing.T) {
			path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}")
			require.True(t, ok)
			var body []byte
			if step.Body != "" {
				body = readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+step.Body)
			}
			first := legacy.request(t, actors[step.Token.User], step.Method, path, body, "")
			second := guarded.request(t, actors[step.Token.User], step.Method, path, body, "")
			require.Equal(t, step.Status, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			require.Equal(t, first.Header.Get("ETag") != "", second.Header.Get("ETag") != "")
			if step.Want != "" {
				want := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+step.Want)
				datedResponse := dated && step.Method == http.MethodGet && strings.Count(path, "/") <= 2
				compareOwnedMatchArchiveBody(t, want, first.Body, datedResponse)
				compareOwnedMatchArchiveBody(t, want, second.Body, datedResponse)
			}
			if step.Status == http.StatusCreated {
				left, err := url.Parse(first.Header.Get("Location"))
				require.NoError(t, err)
				right, err := url.Parse(second.Header.Get("Location"))
				require.NoError(t, err)
				require.NotEmpty(t, left.Path)
				require.Equal(t, left.Path, right.Path)
				if step.Token.User == "userx" {
					verifyCommittedRegistrySupplemental(t, legacy, left.Path, body)
					verifyCommittedRegistrySupplemental(t, guarded, right.Path, body)
				}
			}
		})
	}
}

func verifyCommittedRegistrySupplemental(t *testing.T, api environmentReadClient, path string, body []byte) {
	t.Helper()
	stored := api.request(t, "admin", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
	require.JSONEq(t, string(body), string(stored.Body))
	var document struct {
		Supplemental []json.RawMessage `json:"supplementalSemanticIds"`
	}
	require.NoError(t, json.Unmarshal(stored.Body, &document))
	require.Len(t, document.Supplemental, 2)
}

func TestEmbeddedDescriptorCreatedResponseWithoutReadGrant(t *testing.T) {
	t.Parallel()
	issuer, issue := registrySupplementalTestIdentity(t)
	policy := registrySupplementalCreateOnlyPolicy(t)
	for _, service := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(service, func(t *testing.T) {
			legacy, guarded := registrySupplementalClients(t, service, policy, issuer, issue)
			for _, api := range []environmentReadClient{legacy, guarded} {
				verifyRegistrySupplementalCreateOnly(t, api)
			}
		})
	}
}

func registrySupplementalCreateOnlyPolicy(t *testing.T) []byte {
	t.Helper()
	var input map[string]any
	var grant map[string]any
	raw := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"security_env/access-rules.json")
	require.NoError(t, json.Unmarshal(raw, &input))
	require.NoError(t, json.Unmarshal([]byte(`{"ACL":{"ACCESS":"ALLOW","RIGHTS":["CREATE"],"ATTRIBUTES":[{"CLAIM":"role"}]},
		"OBJECTS":[{"ROUTE":"/shell-descriptors/*/submodel-descriptors"},{"ROUTE":"/shell-descriptors/*/submodel-descriptors/*"}],
		"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"create-only"}]}}`), &grant))
	policy := input["AllAccessPermissionRules"].(map[string]any)
	policy["rules"] = append(policy["rules"].([]any), grant)
	body, err := json.Marshal(input)
	require.NoError(t, err)
	return body
}

func verifyRegistrySupplementalCreateOnly(t *testing.T, api environmentReadClient) {
	t.Helper()
	parent := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"postBody/aasdesc_with_smdesc.json")
	var original map[string]any
	require.NoError(t, json.Unmarshal(parent, &original))
	created := api.request(t, "admin", http.MethodPost, "/shell-descriptors", parent, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	collection := ownedMatchRoute(original["id"].(string)) + "/submodel-descriptors"
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		var child map[string]any
		raw := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"postBody/singlesm.json")
		require.NoError(t, json.Unmarshal(raw, &child))
		id := "urn:fixture:embedded:create-only:" + strings.ToLower(method)
		child["id"] = id
		body, err := json.Marshal(child)
		require.NoError(t, err)
		point := collection + "/" + common.EncodeString(id)
		path := collection
		if method == http.MethodPut {
			path = point
		}
		result := api.request(t, "create-only", method, path, body, "")
		require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
		require.JSONEq(t, string(body), string(result.Body))
		location, err := url.Parse(result.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, point, location.Path)
		denied := api.request(t, "create-only", http.MethodGet, point, nil, "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		verifyCommittedRegistrySupplemental(t, api, point, body)
	}
}

func verifyRegistrySupplementalFirstKey(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	const owner = "urn:fixture:registry-editor-key-position"
	const endpoint = `"endpoints":[{"interface":"AAS-3.0","protocolInformation":{"href":"https://fixture.invalid/submodels"}}]`
	const payload = `{"id":"` + owner + `","submodelDescriptors":[{"id":"permitted",` + endpoint + `,"supplementalSemanticIds":[{
	  "type":"ExternalReference","keys":[{"type":"GlobalReference","value":"WRITTEN_BY_X"}]}]},
	  {"id":"later-key",` + endpoint + `,"supplementalSemanticIds":[{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"FILTER_HIDDEN"},
	  {"type":"GlobalReference","value":"WRITTEN_BY_X"}]}]}]}`
	const rejected = `{"id":"denied-proposal",` + endpoint + `,"supplementalSemanticIds":[{"type":"ExternalReference","keys":[
	  {"type":"GlobalReference","value":"FILTER_HIDDEN"},{"type":"GlobalReference","value":"WRITTEN_BY_X"}]}]}`
	path := ownedMatchRoute(owner) + "/submodel-descriptors"
	for _, client := range []environmentReadClient{legacy, guarded} {
		created := client.request(t, "admin", http.MethodPost, "/shell-descriptors", []byte(payload), "")
		require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
		allowed := client.request(t, "editor", http.MethodGet, path+"/"+common.EncodeString("permitted"), nil, "")
		require.Equal(t, http.StatusOK, allowed.Status, string(allowed.Body))
		denied := client.request(t, "editor", http.MethodGet, path+"/"+common.EncodeString("later-key"), nil, "")
		require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
		attempt := client.request(t, "editor", http.MethodPost, path, []byte(rejected), "")
		require.Equal(t, http.StatusForbidden, attempt.Status, string(attempt.Body))
		missing := client.request(t, "admin", http.MethodGet, path+"/"+common.EncodeString("denied-proposal"), nil, "")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	}
}
