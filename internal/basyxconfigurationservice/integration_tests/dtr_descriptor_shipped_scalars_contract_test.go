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
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/stretchr/testify/require"
)

var shippedDescriptorFields = []string{"administration", "displayName", "description", "assetKind", "assetType", "globalAssetId", "idShort"}
var partialDescriptorFields = []string{"administration", "displayName", "idShort"}

func TestDTRShippedDescriptorScalarsThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedWildcardDescriptorOwners(t, fixture)
	}
	control, publisher, protected, issue := wildcardDescriptorEnvironment(t, guarded)
	policy := shippedDescriptorScalarRules(t)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "dtr-seven-scalars")
	require.NoError(t, err)
	verifyWildcardDescriptorRejectedPolicies(t, control, publisher)
	verifyDescriptorShippedScalarBoundary(t, publisher)
	normal := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	for _, part := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(part, func(t *testing.T) {
			binary := processBinary(t, part)
			first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
			verifyShippedDescriptorScalarPoints(t, first, second)
			verifyShippedDescriptorScalarPage(t, first, second)
			verifyUnmaskedEmbeddedDescriptorScalars(t, first, second)
		})
	}
}

func shippedDescriptorScalarRules(t *testing.T) []byte {
	t.Helper()
	const defaultPolicy = "../../../cmd/digitaltwinregistryservice/config/access_rules/access-rules.json"
	const examplePolicy = "../../../examples/BaSyxDigitalTwinRegistryExample/security_env/access-rules.json"
	stock := readStockDTRRule5(t, defaultPolicy)
	require.Equal(t, stock, readStockDTRRule5(t, examplePolicy))
	filters := stock.scalars
	main := wildcardDescriptorRule()
	main["FORMULA"], main["FILTERLIST"] = stock.formula, filters
	public := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorPublic)
	partial := elementReadTestRule("partial", public)
	partial["OBJECTS"] = []map[string]string{{"ROUTE": public}, {"ROUTE": "/shell-descriptors"}}
	partial["FORMULA"] = map[string]any{"$and": []any{partial["FORMULA"], queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")}}
	partial["FILTERLIST"] = slices.DeleteFunc(slices.Clone(filters), func(filter map[string]any) bool {
		return slices.Contains(partialDescriptorFields, strings.TrimPrefix(filter["FRAGMENT"].(string), "$aasdesc#"))
	})
	return descriptorScalarPolicy(t, main, partial, elementReadTestRule("full", public))
}

type stockDTRRule5 struct {
	formula          map[string]any
	scalars, matches []map[string]any
}

func readStockDTRRule5(t *testing.T, path string) stockDTRRule5 {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- Fixed checked-in policy paths are supplied by the fixture.
	require.NoError(t, err)
	var input struct {
		Policy struct {
			Formulas []struct {
				Name    string         `json:"name"`
				Formula map[string]any `json:"formula"`
			} `json:"DEFFORMULAS"`
			Rules []struct {
				Formula string `json:"USEFORMULA"`
				Filters []struct {
					Fragment string `json:"FRAGMENT"`
					Formula  string `json:"USEFORMULA"`
					Match    bool   `json:"MATCH"`
				} `json:"FILTERLIST"`
			} `json:"rules"`
		} `json:"AllAccessPermissionRules"`
	}
	require.NoError(t, json.Unmarshal(body, &input))
	formulas := make(map[string]map[string]any, len(input.Policy.Formulas))
	for _, definition := range input.Policy.Formulas {
		formulas[definition.Name] = definition.Formula
	}
	require.GreaterOrEqual(t, len(input.Policy.Rules), 5)
	stored := input.Policy.Rules[4]
	require.Equal(t, "bpn_or_public", stored.Formula)
	rule := stockDTRRule5{formula: formulas[stored.Formula]}
	require.NotEmpty(t, rule.formula)
	var fields []string
	for _, filter := range stored.Filters {
		condition := formulas[filter.Formula]
		require.NotEmpty(t, condition)
		projection := map[string]any{"FRAGMENT": filter.Fragment, "CONDITION": condition}
		if filter.Match {
			require.Equal(t, "bpn_or_public_with_header", filter.Formula)
			projection["MATCH"] = true
			rule.matches = append(rule.matches, projection)
			continue
		}
		require.Equal(t, "bpn_match", filter.Formula)
		fields = append(fields, strings.TrimPrefix(filter.Fragment, "$aasdesc#"))
		rule.scalars = append(rule.scalars, projection)
	}
	require.Equal(t, shippedDescriptorFields, fields)
	require.Len(t, rule.matches, 2)
	require.Equal(t, "$aasdesc#specificAssetIds[]", rule.matches[0]["FRAGMENT"])
	require.Equal(t, "$aasdesc#specificAssetIds[].externalSubjectId.keys[]", rule.matches[1]["FRAGMENT"])
	return rule
}

func verifyDescriptorShippedScalarBoundary(t *testing.T, publisher *abacpolicy.Repository) {
	t.Helper()
	const fragment = "$aasdesc#administration"
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"object-write", func(rule map[string]any) { rule["ACL"].(map[string]any)["RIGHTS"] = []string{"READ", "UPDATE"} }},
		{"route-prefix", func(rule map[string]any) { rule["OBJECTS"] = []map[string]string{{"ROUTE": "/shell-descriptors/*"}} }},
		{"embedded-only", func(rule map[string]any) {
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/shell-descriptors/QQ/submodel-descriptors"}}
		}},
		{"scalar-match", func(rule map[string]any) { rule["FILTER"].(map[string]any)["MATCH"] = true }},
		{"outside-stock", func(rule map[string]any) { rule["FILTER"].(map[string]any)["FRAGMENT"] = "$aasdesc#extension" }},
		{"filtered-asset-match", func(rule map[string]any) {
			role := map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "role"}}, map[string]string{"$strVal": "viewer"}}}
			pair := map[string]any{"$match": []any{queryFieldEquals("$aasdesc#specificAssetIds[].name", "Banane"), queryFieldEquals("$aasdesc#specificAssetIds[].value", "248795")}}
			rule["FORMULA"] = map[string]any{"$and": []any{role, pair, queryFieldEquals(shellDescriptorSubjectField, "WRITTEN_BY_Y")}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := descriptorScalarRule()
			rule["FILTER"].(map[string]any)["FRAGMENT"] = fragment
			tc.edit(rule)
			_, err := publisher.ImportPolicyAndActivate(t.Context(), descriptorScalarPolicy(t, rule), tc.name)
			require.ErrorContains(t, err, "ENFORCEMENT-POLICY-")
		})
	}
}

func verifyShippedDescriptorScalarPoints(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, scenario := range []struct {
		actor, id string
		fields    []string
	}{
		{"partner", wildcardDescriptorOwner, shippedDescriptorFields},
		{"other", wildcardDescriptorOther, shippedDescriptorFields},
		{"partner", wildcardDescriptorPublic, nil},
		{"missing", wildcardDescriptorPublic, nil},
		{"numeric", wildcardDescriptorPublic, nil},
		{"space", wildcardDescriptorPublic, nil},
		{"empty", wildcardDescriptorPublic, nil},
		{"partial", wildcardDescriptorPublic, partialDescriptorFields},
		{"full", wildcardDescriptorPublic, shippedDescriptorFields},
	} {
		path := "/shell-descriptors/" + common.EncodeString(scenario.id)
		body := pairedDescriptorScalarPayload(t, legacy, guarded, scenario.actor, path, true)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(body, &doc))
		verifyShippedDescriptorScalarFields(t, doc, scenario.id, scenario.fields)
	}
	for _, id := range []string{wildcardDescriptorOther, "urn:fixture:missing-descriptor"} {
		for _, client := range []environmentReadClient{legacy, guarded} {
			response := client.request(t, "partner", http.MethodGet, "/shell-descriptors/"+common.EncodeString(id), nil, "")
			require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
			require.Empty(t, response.Header.Get("ETag"))
		}
	}
}

func verifyShippedDescriptorScalarPage(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, item := range []struct {
		actor  string
		ids    []string
		fields func(string) []string
	}{
		{"partner", []string{wildcardDescriptorOwner, wildcardDescriptorPublic, wildcardDescriptorEmpty}, func(id string) []string {
			if id == wildcardDescriptorOwner {
				return shippedDescriptorFields
			}
			return nil
		}},
		{"partial", []string{wildcardDescriptorPublic, wildcardDescriptorEmpty}, func(string) []string { return partialDescriptorFields }},
	} {
		body := pairedDescriptorScalarPayload(t, legacy, guarded, item.actor, "/shell-descriptors", false)
		var page struct {
			Result []map[string]any `json:"result"`
		}
		require.NoError(t, json.Unmarshal(body, &page))
		require.ElementsMatch(t, item.ids, wildcardDescriptorResultIDs(t, body))
		for _, doc := range page.Result {
			id := doc["id"].(string)
			verifyShippedDescriptorScalarFields(t, doc, id, item.fields(id))
		}
	}
}

func pairedDescriptorScalarPayload(t *testing.T, legacy, guarded environmentReadClient, actor, path string, validator bool) []byte {
	t.Helper()
	old := legacy.request(t, actor, http.MethodGet, path, nil, "")
	candidate := guarded.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, old.Status, string(old.Body))
	require.Equal(t, old.Status, candidate.Status, string(candidate.Body))
	require.JSONEq(t, string(old.Body), string(candidate.Body))
	if validator {
		require.NotEmpty(t, old.Header.Get("ETag"))
		require.NotEmpty(t, candidate.Header.Get("ETag"))
		cached := guarded.request(t, actor, http.MethodGet, path, nil, candidate.Header.Get("ETag"))
		require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	}
	return candidate.Body
}

func verifyShippedDescriptorScalarFields(t *testing.T, doc map[string]any, id string, fields []string) {
	t.Helper()
	require.Equal(t, id, doc["id"])
	for _, field := range shippedDescriptorFields {
		if slices.Contains(fields, field) {
			require.Contains(t, doc, field, id)
		} else {
			require.NotContains(t, doc, field, id)
		}
	}
	for _, field := range []string{"endpoints", "extensions", "specificAssetIds"} {
		require.Contains(t, doc, field, id)
	}
}

func verifyUnmaskedEmbeddedDescriptorScalars(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	const path = "/submodel-descriptors"
	public := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorPublic) + path
	child := "/" + common.EncodeString(wildcardDescriptorChild)
	for _, route := range []string{public, public + child} {
		body := pairedDescriptorScalarPayload(t, legacy, guarded, "missing", route, true)
		require.Contains(t, string(body), "PublicOwnerChild")
		require.Contains(t, string(body), "embedded description")
		require.Contains(t, string(body), `"administration"`)
	}
	other := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOther) + path
	for _, route := range []string{other, other + child} {
		response := guarded.request(t, "partner", http.MethodGet, route, nil, "")
		require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
		require.Empty(t, response.Header.Get("ETag"))
	}
}
