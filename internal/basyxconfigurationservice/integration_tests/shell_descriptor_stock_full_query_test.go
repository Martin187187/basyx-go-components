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
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const registryFullQueryArchive = "internal/aasregistry/query_integration_tests/"
const shellDescriptorQueryPath = "/query/shell-descriptors"

func TestStockRegistryFullQueryThroughOrdinaryService(t *testing.T) {
	legacy, guarded := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "role": actor, "sub": actor, "exp": expiry.Unix()})
	}
	policy := readRegistryOwnerMaskFixture(t, registryFullQueryArchive+"security_env/access-rules.json")
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-registry-query-exact")
	require.NoError(t, err)
	normal := append(append([]string{}, protected...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
	binary := processBinary(t, "aasregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
	verifyRegistryFullQueryArchive(t, first, second)
	verifyRegistryFullQueryPagination(t, first, second)
	verifyRegistryFullQueryIdentifierProjection(t, first, second)
}

func verifyRegistryFullQueryArchive(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	var replay []ownedMatchArchiveRequest
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryFullQueryArchive+"it_config.json"), &replay))
	require.Len(t, replay, 8)
	actors := map[string]string{"admin": "admin", "usera": "viewer", "userx": "editor"}
	for _, step := range replay {
		t.Run(step.Context, func(t *testing.T) {
			path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}")
			require.True(t, ok)
			var body []byte
			if step.Body != "" {
				body = readRegistryOwnerMaskFixture(t, registryFullQueryArchive+step.Body)
			}
			for _, client := range []environmentReadClient{legacy, guarded} {
				result := requestRegistryFullQueryArchive(t, client, actors[step.Token.User], step.Method, path, body)
				require.Equal(t, step.Status, result.Status, string(result.Body))
				if step.Want != "" {
					want := readRegistryOwnerMaskFixture(t, registryFullQueryArchive+step.Want)
					require.JSONEq(t, string(want), string(result.Body))
				}
			}
		})
	}
}

func requestRegistryFullQueryArchive(t *testing.T, api environmentReadClient, actor, method, path string, body []byte) testenv.HTTPResult {
	t.Helper()
	if actor == "" {
		return testenv.DoHTTP(t, method, api.base+path, body, nil)
	}
	return api.request(t, actor, method, path, body, "")
}

func verifyRegistryFullQueryPagination(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	query := readRegistryOwnerMaskFixture(t, registryFullQueryArchive+"postBody/query_shells_with_filters.json")
	for _, path := range []string{shellDescriptorQueryPath + "?limit=1", shellDescriptorQueryPath + "?limit=1&cursor=" + common.EncodeString("https://example.org/C")} {
		first := legacy.request(t, "admin", http.MethodPost, path, query, "")
		second := guarded.request(t, "admin", http.MethodPost, path, query, "")
		require.Equal(t, http.StatusOK, first.Status, string(first.Body))
		require.Equal(t, first.Status, second.Status, string(second.Body))
		require.JSONEq(t, string(first.Body), string(second.Body))
	}
	outside := shellDescriptorQueryPath + "?limit=1&cursor=" + common.EncodeString("https://example.org/A")
	first := legacy.request(t, "viewer", http.MethodPost, outside, query, "")
	second := guarded.request(t, "viewer", http.MethodPost, outside, query, "")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	require.Equal(t, first.Status, second.Status, string(second.Body))
	require.Contains(t, string(second.Body), "https://example.org/B")
	require.JSONEq(t, string(first.Body), string(second.Body))
	const hidden = "https://example.org/0"
	var seed map[string]any
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryFullQueryArchive+"postBody/simple_aas_D.json"), &seed))
	seed["id"] = hidden
	raw, err := json.Marshal(seed)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, guarded.request(t, "admin", http.MethodPost, "/shell-descriptors", raw, "").Status)
	for _, id := range []string{hidden, "https://example.org/0missing"} {
		path := shellDescriptorQueryPath + "?limit=1&cursor=" + common.EncodeString(id)
		result := guarded.request(t, "viewer", http.MethodPost, path, query, "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		require.JSONEq(t, `{"result":[],"paging_metadata":{}}`, string(result.Body))
	}
}

func verifyRegistryFullQueryIdentifierProjection(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	query := resourceQueryBody(t, "$aasdesc", []string{"https://example.org/B", "https://example.org/C", "https://example.org/D"}, "")
	for _, client := range []environmentReadClient{legacy, guarded} {
		result := client.request(t, "viewer", http.MethodPost, shellDescriptorQueryPath, []byte(query), "")
		assertIdentifierResponse(t, result.Status, result.Body, []string{"https://example.org/B", "https://example.org/C"}, "")
	}
}
