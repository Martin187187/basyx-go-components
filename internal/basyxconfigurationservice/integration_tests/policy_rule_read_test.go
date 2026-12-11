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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func verifySecuredPolicyRuleLists(t *testing.T, publisher *abacpolicy.Repository, base string, token func(string, string, time.Time) string, draftID, foreignID int64) {
	t.Helper()
	const activePath = "/security/abac/active-policy/rules"
	const versions = "/security/abac/policy-versions/"
	get := func(actor, path string) testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, base+path, nil, map[string]string{"Authorization": "Bearer " + token(actor, "policy-api", time.Now().Add(time.Hour))})
	}
	policy := strings.Replace(draftAdministrationPolicy, `"RIGHTS":["UPDATE"]`, `"RIGHTS":["UPDATE","READ"]`, 1)
	version, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(policy), "approved-inspection")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return get("reviewer", activePath).Status == http.StatusOK }, 8*time.Second, 50*time.Millisecond)
	for _, tc := range []struct {
		path   string
		source int64
	}{
		{activePath, version.VersionID},
		{versions + strconv.FormatInt(version.VersionID, 10) + "/rules", version.VersionID},
		{versions + "+00" + strconv.FormatInt(draftID, 10) + "/rules", draftID},
		{versions + strconv.FormatInt(foreignID, 10) + "/rules", foreignID},
		{versions + "9223372036854775807/rules", 9223372036854775807},
	} {
		r := get("reviewer", tc.path)
		require.Equal(t, http.StatusOK, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("ETag"))
		expected, err := publisher.ListRules(t.Context(), tc.source)
		require.NoError(t, err)
		raw, err := json.Marshal(expected)
		require.NoError(t, err)
		require.JSONEq(t, string(raw), string(r.Body))
		require.Equal(t, http.StatusNotFound, get("curator", tc.path).Status)
	}
	require.Equal(t, http.StatusBadRequest, get("reviewer", versions+"bad/rules").Status)
	verifyPolicyRulePosition(t, publisher, get, version.VersionID, foreignID)
	verifyPolicyVersionInspection(t, publisher, get, draftID, foreignID)
	verifyPolicyDefinitionInspection(t, publisher, get, version.VersionID, foreignID)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(draftAdministrationPolicy), "revoke-inspection")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return get("reviewer", activePath).Status == http.StatusNotFound }, 8*time.Second, 50*time.Millisecond)
	require.Equal(t, http.StatusNotFound, get("reviewer", "/security/abac/active-policy").Status)
}

func verifyPolicyDefinitionInspection(t *testing.T, publisher *abacpolicy.Repository, get func(string, string) testenv.HTTPResult, active, foreign int64) {
	t.Helper()
	const versions = "/security/abac/policy-versions/"
	source := strings.Replace(draftAdministrationPolicy, `"rules":[`, `"DEFATTRIBUTES":[{"name":"roles","attributes":[{"CLAIM":"role"}]},{"name":" spaced ","attributes":[{"CLAIM":"sub"}]},{"name":"label%2Ftext","attributes":[{"CLAIM":"sub"}]}],"DEFFORMULAS":[{"name":"always","formula":{"$boolean":true}}],"rules":[`, 1)
	staged, err := publisher.ImportPolicy(t.Context(), []byte(source), "configured-definitions")
	require.NoError(t, err)
	for _, id := range []int64{active, staged.VersionID} {
		path := versions + strconv.FormatInt(id, 10) + "/definitions"
		got := get("reviewer", path)
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		definitions, err := publisher.ListDefinitions(t.Context(), id)
		require.NoError(t, err)
		want, err := json.Marshal(definitions)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, http.StatusNotFound, get("curator", path).Status)
	}
	verifyDefinitionSectionReads(t, publisher, get, active, staged.VersionID, foreign)
	verifyNamedDefinitionReads(t, publisher, get, active, staged.VersionID, foreign)

	for _, id := range []int64{foreign, 9223372036854775807} {
		require.Equal(t, http.StatusNotFound, get("reviewer", versions+strconv.FormatInt(id, 10)+"/definitions").Status)
	}
}

func verifyDefinitionSectionReads(t *testing.T, publisher *abacpolicy.Repository, get func(string, string) testenv.HTTPResult, active, staged, foreign int64) {
	t.Helper()
	const versions = "/security/abac/policy-versions/"
	for _, id := range []int64{active, staged} {
		base := versions + "+00" + strconv.FormatInt(id, 10) + "/definitions/"
		for _, kind := range []string{"attributes", "Attribute", "DEFATTRIBUTES", "attrİbutes", "ACL", "defobjects", "FORMULAS"} {
			got := get("reviewer", base+kind)
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
			value, err := publisher.ListDefinitionsByKind(t.Context(), id, kind)
			require.NoError(t, err)
			want, err := json.Marshal(value)
			require.NoError(t, err)
			require.JSONEq(t, string(want), string(got.Body))
			require.Empty(t, got.Header.Get("ETag"))
		}
		require.Equal(t, http.StatusBadRequest, get("reviewer", base+"other").Status)
		require.Equal(t, http.StatusNotFound, get("curator", base+"attributes").Status)
	}
	for _, id := range []int64{foreign, 9223372036854775807} {
		require.Equal(t, http.StatusNotFound, get("reviewer", versions+strconv.FormatInt(id, 10)+"/definitions/attributes").Status)
	}
}

func verifyNamedDefinitionReads(t *testing.T, publisher *abacpolicy.Repository, get func(string, string) testenv.HTTPResult, active, staged, foreign int64) {
	t.Helper()
	const versions = "/security/abac/policy-versions/"
	base := versions + strconv.FormatInt(staged, 10) + "/definitions/"
	for _, tc := range []struct{ kind, segment, name string }{
		{"Attribute", "roles", "roles"},
		{"DEFATTRIBUTES", "spaced", "spaced"},
		{"attributes", "label%252Ftext", "label%2Ftext"},
		{"formula", "always", "always"},
	} {
		got := get("reviewer", base+tc.kind+"/"+tc.segment)
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		value, err := publisher.GetDefinition(t.Context(), staged, tc.kind, tc.name)
		require.NoError(t, err)
		want, err := json.Marshal(value)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
	}
	for _, path := range []string{base + "acls/roles", base + "attributes/absent", versions + strconv.FormatInt(active, 10) + "/definitions/attributes/roles"} {
		got := get("reviewer", path)
		require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
		require.Contains(t, string(got.Body), "ABACPOLICY-DEFINITION-NOTFOUND")
	}
	got := get("reviewer", versions+strconv.FormatInt(foreign, 10)+"/definitions/attributes/roles")
	require.Equal(t, http.StatusNotFound, got.Status)
	require.Contains(t, string(got.Body), "ABACPOLICY-GET-NOTFOUND")
	require.Equal(t, http.StatusNotFound, get("curator", base+"attributes/roles").Status)
	require.Equal(t, http.StatusBadRequest, get("reviewer", base+"unsupported/roles").Status)
}

func verifyPolicyRulePosition(t *testing.T, publisher *abacpolicy.Repository, get func(string, string) testenv.HTTPResult, active, foreign int64) {
	t.Helper()
	const versions = "/security/abac/policy-versions/"
	route := versions + strconv.FormatInt(active, 10) + "/rules/"
	rules, err := publisher.ListRules(t.Context(), active)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(rules), 2)
	for pos := range rules {
		path := route + "+00" + strconv.Itoa(pos+1)
		got := get("reviewer", path)
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		want, err := json.Marshal(rules[pos])
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, http.StatusNotFound, get("curator", path).Status)
	}
	for _, path := range []string{route + "9223372036854775807", route + "0", route + "bad", versions + strconv.FormatInt(foreign, 10) + "/rules/1"} {
		require.Equal(t, http.StatusBadRequest, get("reviewer", path).Status)
	}
}

func verifyPolicyVersionInspection(t *testing.T, publisher *abacpolicy.Repository, get func(string, string) testenv.HTTPResult, draft, foreign int64) {
	t.Helper()
	const versions = "/security/abac/policy-versions"
	active, err := publisher.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	staged, err := publisher.GetPolicyVersion(t.Context(), draft)
	require.NoError(t, err)
	all, err := publisher.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	for _, tc := range []struct {
		path string
		want any
	}{
		{"/security/abac/active-policy", active},
		{versions, all},
		{versions + "/+00" + strconv.FormatInt(draft, 10), staged},
		{versions + "/" + strconv.FormatInt(active.VersionID, 10), active},
	} {
		result := get("reviewer", tc.path)
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		want, err := json.Marshal(tc.want)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(result.Body))
		require.Empty(t, result.Header.Get("ETag"))
		require.Equal(t, http.StatusNotFound, get("curator", tc.path).Status)
	}
	for _, id := range []int64{foreign, 9223372036854775807} {
		require.Equal(t, http.StatusNotFound, get("reviewer", versions+"/"+strconv.FormatInt(id, 10)).Status)
	}
	require.Equal(t, http.StatusBadRequest, get("reviewer", versions+"/bad").Status)
}
