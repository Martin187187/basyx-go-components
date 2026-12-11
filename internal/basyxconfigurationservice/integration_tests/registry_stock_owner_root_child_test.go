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

const registryStockOwnerArchive = "internal/aasregistry/security_tests/"
const registryStockOwnerRoot = "/shell-descriptors"

func TestStockRegistryRootAndChildOwnershipThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	issuer, issue := registryStockOwnerIdentity(t)
	policy := readRegistryOwnerMaskFixture(t, registryStockOwnerArchive+"security_env/access-rules.json")
	require.Equal(t, "b4b23d8f767392194b8804726472af8f31ac03aa8da31efa2f6247d07a74ae20", fmt.Sprintf("%x", sha256.Sum256(policy)))
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-registry-owner-root-child")
	require.NoError(t, err)
	options := slices.Concat(protected, []string{"SERVER_STRICTVERIFICATION=off"})
	normal := slices.Concat(options, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_SCOPE=archived-registry-owner",
		"ABAC_POLICY_FILE_IMPORT=always", "ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	binary := processBinary(t, "aasregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, options), issue: issue}
	verifyRegistryStockOwnerArchive(t, first, second)
	verifyRegistryStockNamedOwner(t, first)
	verifyRegistryStockNamedOwner(t, second)
	verifyRegistryStockInheritedOwner(t, first)
	verifyRegistryStockInheritedOwner(t, second)
	verifyRegistryBulkAtomicDecisions(t, first)
	verifyRegistryBulkAtomicDecisions(t, second)
	verifyRegistryBulkReplacementAndDelete(t, first)
	verifyRegistryBulkReplacementAndDelete(t, second)
	verifyRegistryBulkStorageBoundary(t, guarded)
}

func registryStockOwnerIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	claims := map[string]map[string]any{
		"admin": {"role": "admin", "clear": 20}, "usera": {"role": "viewer", "clear": 0}, "userb": {"role": "viewer", "clear": 2},
		"userx": {"role": "editor"}, "usery": {"role": "editor", "clear": 2}, "named": {"role": "test"},
	}
	return issuer, func(actor, audience string, expiration time.Time) string {
		token := map[string]any{"iss": issuer, "aud": audience, "sub": actor, "exp": expiration.Unix()}
		for name, value := range claims[actor] {
			token[name] = value
		}
		return sign(token)
	}
}

func registryStockOwnerCall(t *testing.T, client environmentReadClient, actor, method, path string, body []byte) testenv.HTTPResult {
	t.Helper()
	if actor == "" {
		return testenv.DoHTTP(t, method, client.base+path, body, nil)
	}
	return client.request(t, actor, method, path, body, "")
}

func verifyRegistryStockOwnerArchive(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	var replay []struct {
		ownedMatchArchiveRequest
		Action string `json:"action"`
		registryBulkFailure
	}
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryStockOwnerArchive+"it_config.json"), &replay))
	require.Len(t, replay, 157)
	for _, step := range replay {
		path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}")
		require.True(t, ok, step.URL)
		t.Run(step.Context, func(t *testing.T) {
			var body []byte
			if step.Body != "" {
				body = readRegistryOwnerMaskFixture(t, registryStockOwnerArchive+step.Body)
			}
			for _, client := range []environmentReadClient{legacy, guarded} {
				got := registryStockOwnerCall(t, client, step.Token.User, step.Method, path, body)
				require.Equal(t, step.Status, got.Status, string(got.Body))
				if step.Want != "" {
					expected := readRegistryOwnerMaskFixture(t, registryStockOwnerArchive+step.Want)
					verifyRegistryStockOwnerBody(t, step.Action, expected, got.Body)
				}
				if step.Action == testenv.ActionAssertBulkFailure {
					verifyRegistryBulkFailure(t, client, step.Token.User, got, step.registryBulkFailure)
				}
			}
		})
	}
}

func verifyRegistryStockOwnerBody(t *testing.T, action string, expected, actual []byte) {
	t.Helper()
	if action != "ASSERT_RECENT_CHANGE_IDS" {
		require.JSONEq(t, string(expected), string(actual))
		return
	}
	var wanted []string
	require.NoError(t, json.Unmarshal(expected, &wanted))
	var page struct {
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(actual, &page))
	ids := make([]string, 0, len(page.Result))
	for _, document := range page.Result {
		ids = append(ids, document.ID)
	}
	require.ElementsMatch(t, wanted, ids)
}

func verifyRegistryStockNamedOwner(t *testing.T, client environmentReadClient) {
	t.Helper()
	page := client.request(t, "named", http.MethodGet, registryStockOwnerRoot, nil, "")
	require.Equal(t, http.StatusOK, page.Status, string(page.Body))
	verifyRegistryStockOwnerBody(t, "ASSERT_RECENT_CHANGE_IDS", []byte(`["https://example.org/A","https://example.org/X"]`), page.Body)
}

func verifyRegistryStockInheritedOwner(t *testing.T, client environmentReadClient) {
	t.Helper()
	for _, spec := range []struct {
		root, reader string
		editStatus   int
	}{{"A", "", http.StatusCreated}, {"B", "usera", http.StatusForbidden}} {
		childPath := registryStockOwnerRoot + "/" + common.EncodeString("https://example.org/"+spec.root) + "/submodel-descriptors"
		const childBody = `{"id":"urn:fixture:registry13:private-child","endpoints":[{"interface":"SUBMODEL-3.0","protocolInformation":{"href":"https://endpoint.example/private"}}],"semanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"admin-only"}]}}`
		created := client.request(t, "admin", http.MethodPost, childPath, []byte(childBody), "")
		require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
		child := registryStockOwnerCall(t, client, spec.reader, http.MethodGet, childPath+"/"+common.EncodeString("urn:fixture:registry13:private-child"), nil)
		require.Equal(t, http.StatusOK, child.Status, string(child.Body))
		require.JSONEq(t, childBody, string(child.Body))
		newChild := strings.Replace(childBody, "registry13:private-child", "registry13:editor-child", 1)
		edited := client.request(t, "userx", http.MethodPost, childPath, []byte(newChild), "")
		require.Equal(t, spec.editStatus, edited.Status, string(edited.Body))
	}
}
