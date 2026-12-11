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
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const registryPositionalArchive = "internal/aasregistry/security_index_tests/"
const registryPositionalContext = "/test"

func TestStockRegistryPositionalAssetsThroughOrdinaryService(t *testing.T) {
	legacy, guarded := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "role": actor, "sub": actor, "exp": expiry.Unix()})
	}
	policy := readRegistryOwnerMaskFixture(t, registryPositionalArchive+"security_env/access-rules.json")
	require.Equal(t, "1842444fc00fac2d8912f252d533e2a0d6bdf754872995c98e1e2fd328bb845a", fmt.Sprintf("%x", sha256.Sum256(policy)))
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-registry-positional-assets")
	require.NoError(t, err)
	options := slices.Concat(protected, []string{"SERVER_CONTEXTPATH=" + registryPositionalContext, "SERVER_STRICTVERIFICATION=off"})
	normal := append(append([]string{}, options...), "RLS_PV_ENABLED=false", "ABAC_POLICY_SCOPE=archived-positional-registry",
		"ABAC_POLICY_FILE_IMPORT=always", "ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
	binary := processBinary(t, "aasregistryservice")
	first := environmentReadClient{base: startPolicyServiceAtContext(t, binary, normal, registryPositionalContext), issue: issue}
	second := environmentReadClient{base: startPolicyServiceAtContext(t, binary, options, registryPositionalContext), issue: issue}
	verifyRegistryPositionalArchive(t, first, second)
	verifyRegistryPositionalSeed(t, first, second)
}

func requestRegistryPositional(t *testing.T, client environmentReadClient, actor, method, path string, body []byte) testenv.HTTPResult {
	t.Helper()
	if actor == "" {
		return testenv.DoHTTP(t, method, client.base+path, body, nil)
	}
	return client.request(t, actor, method, path, body, "")
}

func verifyRegistryPositionalArchive(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	var replay []ownedMatchArchiveRequest
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryPositionalArchive+"it_config.json"), &replay))
	require.Len(t, replay, 14)
	actors := map[string]string{"": "", "admin": "admin", "usera": "viewer"}
	for _, step := range replay {
		t.Run(step.Context, func(t *testing.T) {
			path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}"+registryPositionalContext)
			require.True(t, ok, step.URL)
			actor, ok := actors[step.Token.User]
			require.True(t, ok, step.Token.User)
			var body []byte
			if step.Body != "" {
				body = readRegistryOwnerMaskFixture(t, registryPositionalArchive+step.Body)
			}
			first := requestRegistryPositional(t, legacy, actor, step.Method, path, body)
			second := requestRegistryPositional(t, guarded, actor, step.Method, path, body)
			require.Equal(t, step.Status, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			if step.Want != "" {
				expected := readRegistryOwnerMaskFixture(t, registryPositionalArchive+step.Want)
				require.JSONEq(t, string(expected), string(first.Body))
				require.JSONEq(t, string(expected), string(second.Body))
			}
			if step.Status == http.StatusNotFound {
				require.Empty(t, first.Header.Get("ETag"))
				require.Empty(t, second.Header.Get("ETag"))
			}
		})
	}
}

func verifyRegistryPositionalSeed(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	const path = "/shell-descriptors"
	for _, client := range clients {
		for i := range 17 {
			id := fmt.Sprintf("https://aaa.invalid/decoy-%02d", i)
			body := []byte(`{"id":"` + id + `","specificAssetIds":[{"name":"wrongPosition","value":"one",
                "externalSubjectId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"PUBLIC_READABLE"},
                    {"type":"GlobalReference","value":"WRITTEN_BY_X"}]}}]}`)
			result := client.request(t, "admin", http.MethodPost, path, body, "")
			require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
		}
		absent := path + "/" + common.EncodeString("https://aaa.invalid/decoy-00")
		for _, actor := range []string{"", "viewer"} {
			hidden := requestRegistryPositional(t, client, actor, http.MethodGet, absent, nil)
			require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
			require.Empty(t, hidden.Header.Get("ETag"))
			first := requestRegistryPositional(t, client, actor, http.MethodGet, path+"?limit=1", nil)
			require.Equal(t, http.StatusOK, first.Status, string(first.Body))
			var page shellDocumentListWire
			require.NoError(t, json.Unmarshal(first.Body, &page))
			require.Len(t, page.Result, 1)
			require.Equal(t, "https://example.org/A", page.Result[0]["id"])
			if actor == "" {
				require.Empty(t, page.PagingMetadata.Cursor)
			} else {
				require.Equal(t, common.EncodeString("https://example.org/B"), page.PagingMetadata.Cursor)
			}
		}
	}
}
