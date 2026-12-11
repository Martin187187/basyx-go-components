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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/stretchr/testify/require"
)

const registryOwnerMasksArchive = "internal/aasregistry/security_filter_tests/"
const registryDefaultPolicy = "cmd/aasregistryservice/config/access_rules/access-rules.json"

func TestStockRegistryOwnerMasksThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "role": actor, "sub": actor, "exp": expiry.Unix()})
	}
	const filterPolicy = registryOwnerMasksArchive + "security_env/access-rules.json"
	for _, profile := range []struct{ name, policy string }{{"default", registryDefaultPolicy}, {"filter-root", filterPolicy}} {
		t.Run(profile.name, func(t *testing.T) {
			legacy, guarded := newFixture(t), newFixture(t)
			_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
			original := readRegistryOwnerMaskFixture(t, profile.policy)
			candidate := registryOwnerMaskCandidate(t, original, profile.policy == filterPolicy)
			_, err := publisher.ImportPolicyAndActivate(t.Context(), candidate, "stock-registry-owner-masks")
			require.NoError(t, err)
			if profile.policy == registryDefaultPolicy {
				verifyRegistryOwnerMaskConflict(t, publisher, original)
			}
			normal := append(append([]string{}, protected...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
				"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", original), "POSTGRES_DSN="+legacy.url.String())
			binary := processBinary(t, "aasregistryservice")
			first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
			verifyRegistryOwnerMaskArchive(t, first, second, profile.policy == filterPolicy)
			verifyRegistryOwnedAssetWitness(t, first, second)
		})
	}
}

func registryOwnerMaskCandidate(t *testing.T, data []byte, rootOnly bool) []byte {
	t.Helper()
	if !rootOnly {
		return data
	}
	// The archived editor rule needs independent embedded supplemental reference support.
	var input map[string]any
	require.NoError(t, json.Unmarshal(data, &input))
	policy := input["AllAccessPermissionRules"].(map[string]any)
	rules := policy["rules"].([]any)
	require.Equal(t, "role_is_editor_written_x", rules[len(rules)-1].(map[string]any)["USEFORMULA"])
	policy["rules"] = rules[:len(rules)-1]
	raw, err := json.Marshal(input)
	require.NoError(t, err)
	return raw
}

func verifyRegistryOwnerMaskConflict(t *testing.T, publisher *abacpolicy.Repository, data []byte) {
	t.Helper()
	var input map[string]any
	require.NoError(t, json.Unmarshal(data, &input))
	policy := input["AllAccessPermissionRules"].(map[string]any)
	rules := policy["rules"].([]any)
	filters := rules[2].(map[string]any)["FILTERLIST"].([]any)
	require.Equal(t, filters[0], filters[1])
	condition := filters[1].(map[string]any)["CONDITION"].(map[string]any)["$eq"].([]any)
	condition[1].(map[string]any)["$strVal"] = "differentPartId"
	rejected, err := json.Marshal(input)
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), rejected, "rejected-conflicting-registry-masks")
	require.ErrorContains(t, err, "conflicting Shell descriptor conditions for one path")
}

func verifyRegistryOwnerMaskArchive(t *testing.T, legacy, guarded environmentReadClient, checkArchive bool) {
	t.Helper()
	var replay []ownedMatchArchiveRequest
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+"it_config.json"), &replay))
	for _, step := range replay[:7] {
		path, ok := strings.CutPrefix(step.URL, "{{BASYX_IT_API_URL}}")
		require.True(t, ok)
		if step.Method == http.MethodPost {
			body := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+step.Body)
			require.Equal(t, http.StatusCreated, legacy.request(t, "admin", step.Method, path, body, "").Status)
			require.Equal(t, http.StatusCreated, guarded.request(t, "admin", step.Method, path, body, "").Status)
			continue
		}
		first := legacy.request(t, "viewer", step.Method, path, nil, "")
		second := guarded.request(t, "viewer", step.Method, path, nil, "")
		require.Equal(t, http.StatusOK, first.Status, string(first.Body))
		require.Equal(t, first.Status, second.Status, string(second.Body))
		require.JSONEq(t, string(first.Body), string(second.Body))
		if checkArchive {
			want := readRegistryOwnerMaskFixture(t, registryOwnerMasksArchive+step.Want)
			require.JSONEq(t, string(want), string(second.Body))
		}
	}
}

func verifyRegistryOwnedAssetWitness(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	const owned = "https://example.org/owned-witness"
	const unrelated = "https://other.invalid/member-without-witness"
	const key = `"externalSubjectId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"WRITTEN_BY_X"}]}`
	docs := map[string]string{
		owned:     `{"id":"` + owned + `","specificAssetIds":[{"name":"customerPartId","value":"mine",` + key + `},{"name":"siblingPartId","value":"same-owner",` + key + `}]}`,
		unrelated: `{"id":"` + unrelated + `","specificAssetIds":[{"name":"remotePartId","value":"other-owner",` + key + `}]}`,
	}
	for id, doc := range docs {
		for _, client := range []environmentReadClient{legacy, guarded} {
			created := client.request(t, "admin", http.MethodPost, "/shell-descriptors", []byte(doc), "")
			require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
		}
		first := legacy.request(t, "viewer", http.MethodGet, ownedMatchRoute(id), nil, "")
		second := guarded.request(t, "viewer", http.MethodGet, ownedMatchRoute(id), nil, "")
		require.Equal(t, http.StatusOK, second.Status, string(second.Body))
		require.JSONEq(t, string(first.Body), string(second.Body))
		if id == owned {
			require.Contains(t, string(second.Body), "siblingPartId")
		} else {
			require.NotContains(t, string(second.Body), "specificAssetIds")
		}
	}
}

func readRegistryOwnerMaskFixture(t *testing.T, path string) []byte {
	t.Helper()
	root, err := os.OpenRoot("../../..")
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(path)
	require.NoError(t, err)
	return raw
}
