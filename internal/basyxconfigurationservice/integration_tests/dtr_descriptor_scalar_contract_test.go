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
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/stretchr/testify/require"
)

func descriptorScalarRule() map[string]any {
	rule := wildcardDescriptorRule()
	formula := rule["FORMULA"].(map[string]any)["$or"].([]any)
	rule["FILTER"] = map[string]any{"FRAGMENT": "$aasdesc#idShort", "CONDITION": formula[0]}
	return rule
}

func descriptorScalarPolicy(t *testing.T, rules ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return raw
}

func TestDTRDescriptorScalarMaskThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	seedWildcardDescriptorOwners(t, f)
	control, publisher, env, issue := wildcardDescriptorEnvironment(t, f)
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	public := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorPublic)
	full := elementReadTestRule("full", public)
	policy, err := publisher.ImportPolicyAndActivate(t.Context(), descriptorScalarPolicy(t, descriptorScalarRule(), full), "descriptor-scalar-mask")
	require.NoError(t, err)
	verifyWildcardDescriptorPublishedTargets(t, f, policy.VersionID)
	verifyWildcardDescriptorRejectedPolicies(t, control, publisher)
	verifyDescriptorScalarPolicyBoundaries(t, control, publisher)
	for _, part := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(part, func(t *testing.T) {
			client := environmentReadClient{base: startPolicyService(t, processBinary(t, part), env), issue: issue}
			verifyDescriptorScalarPoints(t, client, owner, public)
			verifyDescriptorScalarPage(t, client)
			verifyDescriptorScalarChild(t, client, public)
		})
	}
}

func verifyDescriptorScalarPolicyBoundaries(t *testing.T, control *sql.DB, publisher *abacpolicy.Repository) {
	t.Helper()
	exact := descriptorScalarRule()
	exact["OBJECTS"] = []map[string]string{{"ROUTE": "/shell-descriptors"}, {"ROUTE": "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)}}
	draft, err := publisher.ImportPolicy(t.Context(), descriptorScalarPolicy(t, exact), "descriptor-only-routes")
	require.NoError(t, err)
	require.Nil(t, descriptorScalarPolicyFailure(t, control, draft.VersionID))
	for _, name := range []string{"match", "unrelated-field", "discovery", "mixed-discovery", "descriptor-query"} {
		rule := descriptorScalarRule()
		filter := rule["FILTER"].(map[string]any)
		switch name {
		case "match":
			filter["MATCH"] = true
		case "unrelated-field":
			filter["FRAGMENT"], filter["MATCH"] = "$aasdesc#specificAssetIds[]", true
			filter["CONDITION"] = queryFieldEquals("$aasdesc#idShort", "Unrelated")
		case "discovery":
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/lookup/shells/*"}}
		case "mixed-discovery":
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/shell-descriptors"}, {"ROUTE": "/lookup/shells/*"}}
		case "descriptor-query":
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/query/shell-descriptors"}}
		}
		draft, err := publisher.ImportPolicy(t.Context(), descriptorScalarPolicy(t, rule), name)
		require.NoError(t, err)
		failure := descriptorScalarPolicyFailure(t, control, draft.VersionID)
		require.NotNil(t, failure, name)
		require.Contains(t, *failure, "ENFORCEMENT-POLICY-", name)
		_, err = publisher.ActivatePolicy(t.Context(), draft.VersionID)
		require.Error(t, err, name)
	}
}

func descriptorScalarPolicyFailure(t *testing.T, control *sql.DB, version int64) *string {
	t.Helper()
	var failure *string
	query := dialect.Select(goqu.Func("basyx_enforcement.check_staged_policy", "alpha", version))
	require.NoError(t, readRow(t, control, query, &failure))
	return failure
}

func verifyDescriptorScalarPoints(t *testing.T, client environmentReadClient, owner, public string) {
	t.Helper()
	for _, tc := range []struct{ actor, path, visible string }{
		{"partner", owner, "OwnerA"}, {"partner", public, ""}, {"other", public, ""},
		{"missing", public, ""}, {"numeric", public, ""}, {"space", public, ""}, {"empty", public, ""},
		{"full", public, "PublicOwner"},
	} {
		res := client.request(t, tc.actor, http.MethodGet, tc.path, nil, "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		require.NotEmpty(t, res.Header.Get("ETag"))
		var body map[string]any
		require.NoError(t, json.Unmarshal(res.Body, &body))
		if tc.visible == "" {
			require.NotContains(t, body, "idShort")
		} else {
			require.Equal(t, tc.visible, body["idShort"])
		}
		require.Contains(t, body, "description")
	}
	for _, id := range []string{wildcardDescriptorOther, "urn:fixture:missing-descriptor"} {
		res := client.request(t, "partner", http.MethodGet, "/shell-descriptors/"+common.EncodeString(id), nil, "")
		require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
	}
}

func verifyDescriptorScalarPage(t *testing.T, client environmentReadClient) {
	t.Helper()
	res := client.request(t, "partner", http.MethodGet, "/shell-descriptors", nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	var page struct {
		Result []map[string]any `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Body, &page))
	require.ElementsMatch(t, []string{wildcardDescriptorOwner, wildcardDescriptorPublic, wildcardDescriptorEmpty},
		wildcardDescriptorResultIDs(t, res.Body))
	for _, item := range page.Result {
		if item["id"] == wildcardDescriptorOwner {
			require.Equal(t, "OwnerA", item["idShort"])
		} else {
			require.NotContains(t, item, "idShort")
		}
	}
}

func verifyDescriptorScalarChild(t *testing.T, client environmentReadClient, public string) {
	t.Helper()
	collection := public + "/submodel-descriptors"
	for _, path := range []string{collection, collection + "/" + common.EncodeString(wildcardDescriptorChild)} {
		res := client.request(t, "missing", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		require.NotEmpty(t, res.Header.Get("ETag"))
		require.Contains(t, string(res.Body), "PublicOwnerChild")
	}
}
