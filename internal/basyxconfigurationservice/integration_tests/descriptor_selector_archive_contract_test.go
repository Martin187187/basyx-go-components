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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const dtrSelectorArchiveDirectory = "../../digitaltwinregistry/security_tests"
const dtrSelectorArchivePolicy = "docker_compose/security_env/access-rules.json"
const dtrSelectorArchiveContext = "/api/v3"

type dtrSelectorArchiveStep struct {
	Context        string
	Method         string
	Endpoint       string
	Data           string
	ShouldMatch    string
	ExpectedStatus int
	Token          *struct{ User string }
}

func TestExactDTRSecurityPolicyThroughOrdinaryArchive(t *testing.T) {
	t.Parallel()
	files, err := os.OpenRoot(dtrSelectorArchiveDirectory)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, files.Close()) })
	raw := readDescriptorArchiveFixture(t, files, dtrSelectorArchivePolicy)
	hash := sha256.Sum256(raw)
	require.Equal(t, "6bc2ac6226a060c7e3e88ab4328b9ac701b5e8dc9b5ab0f96e7e27b32973803d", hex.EncodeToString(hash[:]))
	issuer, issue := dtrSelectorArchiveIdentity(t)
	legacy, guarded := newFixture(t), newFixture(t)
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "exact-dtr-security")
	require.NoError(t, err)

	pinned := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", raw), "POSTGRES_DSN=" + legacy.url.String()})
	binary := processBinary(t, "digitaltwinregistryservice")
	first := mountDTRSelectorArchive(t, binary, pinned, issue)
	second := mountDTRSelectorArchive(t, binary, protected, issue)
	checkDTRSelectorArchive(t, files, first, second)
	checkDTRInclusiveDescriptorCutoff(t, files, first, second)
}

func dtrSelectorArchiveIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(user, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "sub": user, "aud": audience, "exp": expiration.Unix(),
			"preferred_username": user}
		return sign(claims)
	}
}

func mountDTRSelectorArchive(t *testing.T, binary string, env []string, issue func(string, string, time.Time) string) environmentReadClient {
	t.Helper()
	opts := slices.Concat(env, []string{"SERVER_CONTEXTPATH=" + dtrSelectorArchiveContext, "SERVER_STRICTVERIFICATION=off"})
	return environmentReadClient{base: startPolicyServiceAtContext(t, binary, opts, dtrSelectorArchiveContext), issue: issue}
}

func readDescriptorArchiveFixture(t *testing.T, files *os.Root, name string) []byte {
	t.Helper()
	if name == "" {
		return nil
	}
	body, err := files.ReadFile(name)
	require.NoError(t, err)
	return body
}

func checkDTRSelectorArchive(t *testing.T, files *os.Root, legacy, guarded environmentReadClient) {
	t.Helper()
	var steps []dtrSelectorArchiveStep
	require.NoError(t, json.Unmarshal(readDescriptorArchiveFixture(t, files, "it_config.json"), &steps))
	require.Len(t, steps, 9)
	executed := 0
	for _, step := range steps {
		if step.Method == "" {
			continue
		}
		executed++
		t.Run(step.Context, func(t *testing.T) {
			path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}"+dtrSelectorArchiveContext)
			require.NotNil(t, step.Token)
			body := readDescriptorArchiveFixture(t, files, step.Data)
			want := legacy.request(t, step.Token.User, step.Method, path, body, "")
			got := guarded.request(t, step.Token.User, step.Method, path, body, "")
			require.Equal(t, step.ExpectedStatus, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			if step.ShouldMatch != "" {
				expected := readDescriptorArchiveFixture(t, files, step.ShouldMatch)
				legacyDocument := ownedMatchCanonicalDates(t, want.Body)
				require.Equal(t, ownedMatchCanonicalDates(t, expected), legacyDocument)
				require.Equal(t, legacyDocument, ownedMatchCanonicalDates(t, got.Body))
			}
		})
	}
	require.Equal(t, 8, executed)
}

func checkDTRInclusiveDescriptorCutoff(t *testing.T, files *os.Root, legacy, guarded environmentReadClient) {
	t.Helper()
	const cutoff = "2026-05-18T14:18:00.748914Z"
	path := "/shell-descriptors?createdAfter=" + url.QueryEscape(cutoff)
	shouldMatch := readDescriptorArchiveFixture(t, files, "expected/shell-descriptors/created_after_2025_result.json")
	for _, api := range []environmentReadClient{legacy, guarded} {
		got := api.request(t, "admin", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		require.Equal(t, ownedMatchCanonicalDates(t, shouldMatch), ownedMatchCanonicalDates(t, got.Body))
	}
}

func TestDescriptorClaimPrefixThroughOrdinaryRegistry(t *testing.T) {
	t.Parallel()
	files, err := os.OpenRoot(filepath.Join("..", "..", "aasregistry", "security_operator_tests"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, files.Close()) })
	operators := readDescriptorArchiveFixture(t, files, "security_env/access-rules.json")
	path := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorPublic)
	rule := map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "role"}}, "RIGHTS": []string{"READ"}, "ACCESS": "ALLOW"},
		"OBJECTS": []map[string]string{{"ROUTE": path}},
		"FORMULA": descriptorRolePrefix(t, operators),
	}
	policy := descriptorScalarPolicy(t, rule)
	issuer, issue := descriptorPrefixIdentity(t)
	legacy, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{legacy, guarded} {
		seedWildcardDescriptorOwners(t, f)
	}
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, false)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), policy, "typed-descriptor-claim-prefix")
	require.NoError(t, err)
	pinned := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	binary := processBinary(t, "aasregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, pinned), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
	checkDescriptorPrefixActors(t, path, first, second)
}

func descriptorRolePrefix(t *testing.T, operators []byte) json.RawMessage {
	t.Helper()
	var file struct {
		Policy struct {
			Formulas []struct {
				Name    string          `json:"name"`
				Formula json.RawMessage `json:"formula"`
			} `json:"DEFFORMULAS"`
		} `json:"AllAccessPermissionRules"`
	}
	require.NoError(t, json.Unmarshal(operators, &file))
	for _, item := range file.Policy.Formulas {
		if item.Name == "role_starts_with_view" {
			return item.Formula
		}
	}
	t.Fatal("Registry operator fixture must define role_starts_with_view")
	return nil
}

func descriptorPrefixIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	roles := map[string]any{"viewer": "viewer", "case-mismatch": "Viewer", "middle-only": "previewer",
		"non-string": []string{"viewer"}, "numeric": 10}
	return issuer, func(actor, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "sub": actor, "aud": audience, "exp": expiration.Unix()}
		if role, exists := roles[actor]; exists {
			claims["role"] = role
		}
		return sign(claims)
	}
}

func checkDescriptorPrefixActors(t *testing.T, path string, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, actor := range []string{"viewer", "case-mismatch", "middle-only", "non-string", "numeric", "missing"} {
		t.Run(actor, func(t *testing.T) {
			want := legacy.request(t, actor, http.MethodGet, path, nil, "")
			got := guarded.request(t, actor, http.MethodGet, path, nil, "")
			expected := http.StatusForbidden
			if actor == "viewer" {
				expected = http.StatusOK
			}
			require.Equal(t, expected, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			if got.Status == http.StatusOK {
				require.JSONEq(t, string(want.Body), string(got.Body))
			}
		})
	}
}
