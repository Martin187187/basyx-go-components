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

const dtrMixedPolicyArchive = "internal/digitaltwinregistry/integration_tests/"
const dtrMixedPublicID = "e1eba3d7-91f0-4dac-a730-eaa1d35e035c-2"

func TestStockDTRMixedDescriptorLookupThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedRule5DescriptorAssets(t, fixture)
	}
	issuer, issue := dtrMixedLookupIdentity(t)
	policy := readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+"docker_compose/security_env/access-rules.json")
	require.Equal(t, "282c6f870afe1c64530e269722bf22dce7d1bd1aa1bb5f90d17649b0f3bef6d4", fmt.Sprintf("%x", sha256.Sum256(policy)))
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "stock-dtr-mixed-lookup")
	require.NoError(t, err)
	options := slices.Concat(protected, []string{"SERVER_STRICTVERIFICATION=off", "GENERAL_SUPPORTSSINGULARSUPPLEMENTALSEMANTICID=true"})
	normal := slices.Concat(options, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_SCOPE=archived-dtr-mixed",
		"ABAC_POLICY_FILE_IMPORT=always", "ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	binary := processBinary(t, "digitaltwinregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, options), issue: issue}
	verifyDTRMixedPublicFixture(t, first, second)
	verifyDTRComposedDescriptorPages(t, first, second)
	verifyDTRMixedLookupOwners(t, first, second)
}

func verifyDTRComposedDescriptorPages(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	private := readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+"postBody/aas_shell_no_public_readable.json")
	for _, client := range []environmentReadClient{legacy, guarded} {
		created := client.request(t, "admin", http.MethodPost, "/shell-descriptors", private, "")
		require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	}
	var archive []testenv.JSONSuiteStep
	require.NoError(t, json.Unmarshal(readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+"it_config.json"), &archive))
	comparisons := 0
	for index, step := range archive {
		path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}")
		if step.Method != http.MethodGet || !strings.HasPrefix(path, "/shell-descriptors?assetIds=") {
			continue
		}
		comparisons++
		t.Run(fmt.Sprintf("assetIds/%d", index), func(t *testing.T) {
			verifyDTRComposedDescriptorPage(t, legacy, guarded, step, path)
		})
	}
	require.Equal(t, 52, comparisons)
}

func verifyDTRComposedDescriptorPage(t *testing.T, legacy, guarded environmentReadClient, step testenv.JSONSuiteStep, path string) {
	t.Helper()
	actor := step.Headers["Edc-Bpn"]
	if step.Token != nil {
		actor = step.Token.User
	}
	want := dtrMixedGet(t, legacy, actor, path)
	got := dtrMixedGet(t, guarded, actor, path)
	require.Equal(t, step.ExpectedStatus, want.Status, string(want.Body))
	require.Equal(t, want.Status, got.Status, string(got.Body))
	if step.ShouldMatch != "" {
		document := readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+step.ShouldMatch)
		compareOwnedMatchArchiveBody(t, document, want.Body, true)
		compareOwnedMatchArchiveBody(t, document, got.Body, true)
	}
}

func dtrMixedLookupIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(actor, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": actor, "exp": expiration.Unix()}
		if actor == "admin" {
			claims["role"] = []string{"view_digital_twin", "add_digital_twin", "update_digital_twin", "delete_digital_twin"}
		} else {
			claims["Edc-Bpn"] = actor
		}
		return sign(claims)
	}
}

func dtrMixedGet(t *testing.T, client environmentReadClient, actor, path string) testenv.HTTPResult {
	t.Helper()
	if actor == "" {
		return testenv.DoHTTP(t, http.MethodGet, client.base+path, nil, nil)
	}
	return client.request(t, actor, http.MethodGet, path, nil, "")
}

func verifyDTRMixedPublicFixture(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	body := readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+"postBody/aas_shell.json")
	for _, client := range []environmentReadClient{legacy, guarded} {
		created := client.request(t, "admin", http.MethodPost, "/shell-descriptors", body, "")
		require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	}
	for actor, want := range map[string]string{
		"": "expected/public_result.json", "BPN_COMPANY_001": "expected/bpn1.json", "BPN_COMPANY_002": "expected/bpn2.json",
		"BPNL00000000015G": "expected/bpnRandom.json", "admin": "postBody/aas_shell.json",
	} {
		t.Run("stock/"+actor, func(t *testing.T) {
			path := "/shell-descriptors/" + common.EncodeString(dtrMixedPublicID)
			document := readRegistryOwnerMaskFixture(t, dtrMixedPolicyArchive+want)
			first := dtrMixedGet(t, legacy, actor, path)
			second := dtrMixedGet(t, guarded, actor, path)
			require.Equal(t, http.StatusOK, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			compareOwnedMatchArchiveBody(t, document, first.Body, true)
			compareOwnedMatchArchiveBody(t, document, second.Body, true)
			path = "/lookup/shells/" + common.EncodeString(dtrMixedPublicID)
			first = dtrMixedGet(t, legacy, actor, path)
			second = dtrMixedGet(t, guarded, actor, path)
			require.Equal(t, http.StatusOK, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			require.NotEmpty(t, second.Header.Get("ETag"))
			require.JSONEq(t, string(first.Body), string(second.Body))
		})
	}
}

func verifyDTRMixedLookupOwners(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	target := common.EncodeString(wildcardDescriptorOther)
	descriptorPath, discoveryPath := "/shell-descriptors/"+target, "/lookup/shells/"+target
	expected := `[{"name":"discovery-key","value":"discovery-key"}]`
	for _, client := range []environmentReadClient{legacy, guarded} {
		hiddenDescriptor := dtrMixedGet(t, client, rule5Partner, descriptorPath)
		require.Equal(t, http.StatusNotFound, hiddenDescriptor.Status, string(hiddenDescriptor.Body))
		links := dtrMixedGet(t, client, rule5Partner, discoveryPath)
		require.Equal(t, http.StatusOK, links.Status, string(links.Body))
		require.JSONEq(t, expected, string(links.Body))
		descriptor := dtrMixedGet(t, client, rule5Peer, descriptorPath)
		require.Equal(t, http.StatusOK, descriptor.Status, string(descriptor.Body))
	}
	deniedLegacy := dtrMixedGet(t, legacy, rule5Peer, discoveryPath)
	require.Equal(t, http.StatusOK, deniedLegacy.Status, string(deniedLegacy.Body))
	require.JSONEq(t, `[]`, string(deniedLegacy.Body))
	for _, path := range []string{discoveryPath, "/lookup/shells/" + common.EncodeString("urn:fixture:dtr:absent")} {
		denied := dtrMixedGet(t, guarded, rule5Peer, path)
		require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
	}
}
