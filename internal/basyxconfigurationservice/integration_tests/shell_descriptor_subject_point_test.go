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
	"slices"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const missingSubjectDescriptor = "urn:fixture:absent:descriptor-subject"

func subjectPointRule() map[string]any {
	subject := map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "Edc-Bpn"}}, map[string]string{"$field": shellDescriptorSubjectField}}}
	either := map[string]any{"$or": []any{subject, queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")}}
	objects := make([]map[string]string, 0, len(shellDescriptorIDs)+1)
	for _, id := range append(slices.Clone(shellDescriptorIDs), missingSubjectDescriptor) {
		objects = append(objects, map[string]string{"ROUTE": "/shell-descriptors/" + common.EncodeString(id)})
	}
	return map[string]any{"ACL": map[string]any{"ACCESS": "ALLOW", "RIGHTS": []string{"READ"}, "ATTRIBUTES": []map[string]string{{"GLOBAL": "ANONYMOUS"}}}, "OBJECTS": objects,
		"FORMULA": map[string]any{"$and": []any{map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "role"}}, map[string]string{"$strVal": "reader"}}}, either}},
		"FILTER":  map[string]any{"FRAGMENT": "$aasdesc#idShort", "CONDITION": map[string]bool{"$boolean": false}}}
}

func subjectPointPolicy(t *testing.T, rule map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
	require.NoError(t, err)
	return raw
}

func TestShellDescriptorSubjectOnAddressedService(t *testing.T) {
	legacy, guarded, publisher := subjectPointServices(t, subjectPointRule())
	checkRejectedSubjectPointPolicies(t, publisher)
	for _, tc := range []struct {
		subject, id string
		visible     bool
	}{
		{"partner", shellDescriptorIDs[0], false},
		{"partner", shellDescriptorIDs[1], true},
		{"partner", shellDescriptorIDs[2], true},
		{"unrelated-tenant", shellDescriptorIDs[2], false},
		{"case-mismatch", shellDescriptorIDs[2], false},
		{"no-bpn", shellDescriptorIDs[1], true},
		{"no-bpn", shellDescriptorIDs[2], false},
		{"empty-bpn", shellDescriptorIDs[2], false},
		{"no-bpn", shellDescriptorIDs[3], true},
		{"partner", missingSubjectDescriptor, false},
	} {
		t.Run(tc.subject+"_"+tc.id, func(t *testing.T) {
			path := "/shell-descriptors/" + common.EncodeString(tc.id)
			want := legacy.request(t, tc.subject, http.MethodGet, path, nil, "")
			got := guarded.request(t, tc.subject, http.MethodGet, path, nil, "")
			if !tc.visible {
				require.Equal(t, http.StatusNotFound, want.Status, string(want.Body))
				require.Equal(t, want.Status, got.Status, string(got.Body))
				require.Empty(t, got.Header.Get("ETag"))
				return
			}
			require.Equal(t, http.StatusOK, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			require.JSONEq(t, string(want.Body), string(got.Body))
			require.NotContains(t, string(got.Body), `"idShort"`)
			tag := want.Header.Get("ETag")
			require.NotEmpty(t, tag)
			require.Equal(t, tag, got.Header.Get("ETag"))
			for _, client := range []environmentReadClient{legacy, guarded} {
				result := client.request(t, tc.subject, http.MethodGet, path, nil, tag)
				require.Equal(t, http.StatusNotModified, result.Status, string(result.Body))
				require.Empty(t, result.Body)
			}
		})
	}
}

func subjectPointServices(t *testing.T, rule map[string]any) (environmentReadClient, environmentReadClient, *abacpolicy.Repository) {
	t.Helper()
	ref, f := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{ref, f} {
		storeShellDescriptorModels(t, fixture)
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected)
	scopes := f.split()
	scopes[0].StartupPublisher = f.alpha
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{f.reader}, []string{f.protected}, nil
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	raw := subjectPointPolicy(t, rule)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "public-descriptor-point")
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		claims := map[string]any{"sub": actor, "role": "reader", "iss": issuer, "aud": audience, "exp": expiry.Unix()}
		if value, ok := map[string]string{"partner": "unrelated", "unrelated-tenant": "elsewhere", "case-mismatch": "UNRELATED", "empty-bpn": ""}[actor]; ok {
			claims["Edc-Bpn"] = value
		}
		return sign(claims)
	}
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"ABAC_ENABLED=true", "REBAC_ENABLED=false", "ABAC_POLICY_SCOPE=alpha", "ABAC_MANAGEMENT_API_ENABLED=false", "BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	binary := processBinary(t, "aasregistryservice")
	normal := startPolicyService(t, binary, slices.Concat(env, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", raw), "POSTGRES_DSN=" + ref.url.String()}))
	restricted := startPolicyService(t, binary, slices.Concat(env, []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_POLICY_FILE_IMPORT=never", "POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected), "RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected]))}))
	return environmentReadClient{base: normal, issue: issue}, environmentReadClient{base: restricted, issue: issue}, publisher
}

func checkRejectedSubjectPointPolicies(t *testing.T, publisher *abacpolicy.Repository) {
	t.Helper()
	for _, objects := range [][]map[string]string{
		{{"ROUTE": "/submodels/*"}}, {{"ROUTE": "/shell-descriptors/QQ/asset-information"}},
		{{"ROUTE": "/shell-descriptors/QQ"}, {"ROUTE": "/concept-descriptions/QQ"}},
	} {
		rule := subjectPointRule()
		rule["OBJECTS"] = objects
		_, err := publisher.ImportPolicyAndActivate(t.Context(), subjectPointPolicy(t, rule), "unsupported-subject-point")
		require.ErrorContains(t, err, "ENFORCEMENT-POLICY")
	}
	field := queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")
	for _, formula := range []any{
		map[string]any{"$not": field},
		map[string]any{"$or": []any{field, map[string]bool{"$boolean": true}}},
		map[string]any{"$and": []any{field, field}},
	} {
		rule := subjectPointRule()
		rule["FORMULA"] = formula
		_, err := publisher.ImportPolicyAndActivate(t.Context(), subjectPointPolicy(t, rule), "unsupported-subject-condition")
		require.ErrorContains(t, err, "unsupported combination")
	}
	rule := subjectPointRule()
	rule["ACL"].(map[string]any)["RIGHTS"] = []string{"READ", "UPDATE"}
	rule["OBJECTS"] = []map[string]string{{"ROUTE": "/concept-descriptions/QQ"}}
	_, err := publisher.ImportPolicyAndActivate(t.Context(), subjectPointPolicy(t, rule), "unqualified-write")
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY")
}
