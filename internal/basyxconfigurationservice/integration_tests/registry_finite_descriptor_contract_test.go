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
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const registryFiniteDescriptorPage = "/shell-descriptors"
const registryFiniteDescriptorPublic = "urn:aas:demo:public"
const registryFiniteDescriptorRegex = "urn:aas:regex-42"
const registryFiniteDescriptorOutside = "urn:aas:regex-999"
const registryFiniteDescriptorHidden = "urn:aaa:unrelated:000"

func TestRegistryOperatorPolicyThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	files, err := os.OpenRoot("../../aasregistry/security_operator_tests")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, files.Close()) })
	stock := readDescriptorArchiveFixture(t, files, "security_env/access-rules.json")
	digest := sha256.Sum256(stock)
	require.Equal(t, "f51d9354c1955a70daa521def1f5f350e6853090276a39508d43e990cdcd0e7a", hex.EncodeToString(digest[:]))
	var suite []dtrSelectorArchiveStep
	require.NoError(t, json.Unmarshal(readDescriptorArchiveFixture(t, files, "it_config.json"), &suite))
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedFiniteRegistryDecoys(t, fixture)
	}
	issuer, issue := registryFiniteDescriptorIdentity(t)
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, false)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), stock, "exact-registry-descriptor-operators")
	require.NoError(t, err)
	pinned := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", stock), "POSTGRES_DSN=" + legacy.url.String()})
	binary := processBinary(t, "aasregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, pinned), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
	checkRegistryDescriptorOperatorArchive(t, files, suite, first, second, legacy, guarded)
	verifyTypedRegistryDescriptorPage(t, first, second)
	for _, client := range []environmentReadClient{first, second} {
		checkFiniteRegistryDescriptorRouteBoundary(t, client)
	}
}

func seedFiniteRegistryDecoys(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("urn:aaa:unrelated:%03d", i)
		err := insertShellDescriptorFixture(ctx, f.db, model.AssetAdministrationShellDescriptor{Id: id})
		require.NoError(t, err)
	}
	err := insertShellDescriptorFixture(ctx, f.db, model.AssetAdministrationShellDescriptor{Id: registryFiniteDescriptorOutside})
	require.NoError(t, err)
}

func registryFiniteDescriptorIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	roles := map[string]string{"userx": "editor", "usery": "editor", "usera": "viewer", "userb": "martin"}
	return issuer, func(user, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "sub": user, "aud": audience, "exp": expiration.Unix(), "role": roles[user]}
		if user == "userb" || user == "usery" {
			claims["clear"] = 2
		}
		return sign(claims)
	}
}

func checkRegistryDescriptorOperatorArchive(t *testing.T, files *os.Root, suite []dtrSelectorArchiveStep,
	legacy, guarded environmentReadClient, fixtures ...*scopeFixture,
) {
	t.Helper()
	checked := 0
	for _, step := range suite {
		path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}")
		switch step.Method {
		case http.MethodPost:
			if step.Data == "postBody/time_allow_descriptor.json" {
				checkFiniteRegistryDescriptorPage(t, guarded)
			}
			seedRegistryOperatorDescriptor(t, readDescriptorArchiveFixture(t, files, step.Data), fixtures)
		case http.MethodGet:
			if !strings.HasPrefix(path, registryFiniteDescriptorPage) {
				continue
			}
			checked++
			t.Run(step.Context, func(t *testing.T) {
				checkFiniteRegistryDescriptorResult(t, files, step, path, legacy, guarded)
			})
		}
	}
	require.Equal(t, 22, checked)
}

func seedRegistryOperatorDescriptor(t *testing.T, raw []byte, fixtures []*scopeFixture) {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	for _, fixture := range fixtures {
		var value model.AssetAdministrationShellDescriptor
		require.NoError(t, value.UnmarshalJSON(raw))
		err := insertShellDescriptorFixture(ctx, fixture.db, value)
		require.NoError(t, err)
	}
}

func checkFiniteRegistryDescriptorResult(t *testing.T, files *os.Root, step dtrSelectorArchiveStep, path string, clients ...environmentReadClient) {
	t.Helper()
	for _, client := range clients {
		var result testenv.HTTPResult
		if step.Token == nil {
			result = testenv.DoHTTP(t, http.MethodGet, client.base+path, nil, nil)
		} else {
			result = client.request(t, step.Token.User, http.MethodGet, path, nil, "")
		}
		require.Equal(t, step.ExpectedStatus, result.Status, string(result.Body))
		if step.ShouldMatch != "" {
			require.JSONEq(t, string(readDescriptorArchiveFixture(t, files, step.ShouldMatch)), string(result.Body))
		}
	}
}

func checkFiniteRegistryDescriptorPage(t *testing.T, client environmentReadClient) {
	t.Helper()
	first := client.request(t, "userx", http.MethodGet, registryFiniteDescriptorPage+"?limit=1", nil, "")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	require.Contains(t, string(first.Body), registryFiniteDescriptorPublic)
	require.NotContains(t, string(first.Body), registryFiniteDescriptorOutside)
	next := common.EncodeString(registryFiniteDescriptorRegex)
	require.Contains(t, string(first.Body), next)
	second := client.request(t, "userx", http.MethodGet, registryFiniteDescriptorPage+"?limit=1&cursor="+next, nil, "")
	require.Equal(t, http.StatusOK, second.Status, string(second.Body))
	require.Contains(t, string(second.Body), registryFiniteDescriptorRegex)
	require.NotContains(t, string(second.Body), registryFiniteDescriptorPublic)
	for _, cursor := range []string{registryFiniteDescriptorHidden, "urn:aaa:absent"} {
		result := client.request(t, "userx", http.MethodGet, registryFiniteDescriptorPage+"?cursor="+common.EncodeString(cursor), nil, "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		require.JSONEq(t, `{"paging_metadata":{},"result":[]}`, string(result.Body))
	}
}

func verifyTypedRegistryDescriptorPage(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	query := registryFiniteDescriptorPage + "?limit=5"
	want := legacy.request(t, "usery", http.MethodGet, query, nil, "")
	got := guarded.request(t, "usery", http.MethodGet, query, nil, "")
	require.Equal(t, http.StatusOK, want.Status, string(want.Body))
	require.Equal(t, want.Status, got.Status, string(got.Body))
	require.JSONEq(t, string(want.Body), string(got.Body))
	var page struct {
		Result []struct{ ID string }   `json:"result"`
		Paging struct{ Cursor string } `json:"paging_metadata"`
	}
	require.NoError(t, json.Unmarshal(got.Body, &page))
	require.Len(t, page.Result, 5)
	for i, id := range []string{registryFiniteDescriptorPublic, "urn:aas:dt-field-allow", "urn:aas:mixed-cast-allow",
		"urn:aas:mixed-cast-allow2", "urn:aas:mixed-cast-allow3"} {
		require.Equal(t, id, page.Result[i].ID)
	}
	require.Equal(t, common.EncodeString(registryFiniteDescriptorRegex), page.Paging.Cursor)
}

func checkFiniteRegistryDescriptorRouteBoundary(t *testing.T, client environmentReadClient) {
	t.Helper()
	query := []byte(resourceQueryBody(t, "$aasdesc", []string{registryFiniteDescriptorRegex}, ""))
	result := client.request(t, "userx", http.MethodPost, "/query/shell-descriptors", query, "")
	require.Equal(t, http.StatusForbidden, result.Status, string(result.Body))
	visible := registryFiniteDescriptorPage + "/" + common.EncodeString(registryFiniteDescriptorRegex) + "/submodel-descriptors"
	page := client.request(t, "userx", http.MethodGet, visible, nil, "")
	require.Equal(t, http.StatusOK, page.Status, string(page.Body))
}
