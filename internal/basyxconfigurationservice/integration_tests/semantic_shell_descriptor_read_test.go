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
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const wildcardDescriptorOwner = "urn:fixture:dtr-wildcard:partner-a"
const wildcardDescriptorOther = "urn:fixture:dtr-wildcard:partner-b"
const wildcardDescriptorPublic = "urn:fixture:dtr-wildcard:public"
const wildcardDescriptorEmpty = "urn:fixture:dtr-wildcard:public-empty"
const wildcardDescriptorChild = "urn:fixture:dtr-wildcard:shared-child"

func wildcardDescriptorRule() map[string]any {
	partner := map[string]any{"$eq": []any{
		map[string]any{"$attribute": map[string]string{"CLAIM": "Edc-Bpn"}},
		map[string]string{"$field": shellDescriptorSubjectField},
	}}
	return map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": []map[string]string{{"GLOBAL": "ANONYMOUS"}}, "RIGHTS": []string{"READ"}, "ACCESS": "ALLOW"},
		"OBJECTS": []map[string]string{{"DESCRIPTOR": `$aasdesc("*")`}},
		"FORMULA": map[string]any{"$or": []any{partner, queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")}},
	}
}

func wildcardDescriptorPolicy(t *testing.T, rule map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
	require.NoError(t, err)
	return raw
}

func seedWildcardDescriptorOwners(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := descriptors.WithAllowAASDescriptorCreatedAtOverride(common.ContextWithConfig(t.Context(), &common.Config{}))
	created := time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)
	for _, data := range []struct{ id, key, name string }{
		{wildcardDescriptorOwner, "fixture-partner-a", "OwnerA"},
		{wildcardDescriptorOther, "fixture-partner-b", "OwnerB"},
		{wildcardDescriptorPublic, "PUBLIC_READABLE", "PublicOwner"},
		{wildcardDescriptorEmpty, "PUBLIC_READABLE", "EmptyOwner"},
	} {
		var value model.AssetAdministrationShellDescriptor
		require.NoError(t, value.UnmarshalJSON([]byte(shellPointDocument)))
		value.Id, value.IdShort, value.CreatedAt = data.id, data.name, &created
		value.SpecificAssetIds = []types.ISpecificAssetID{discoveryAsset("fixtureOwner", data.name, data.key)}
		if data.id == wildcardDescriptorEmpty {
			value.SubmodelDescriptors = nil
		} else {
			value.SubmodelDescriptors[0].Id, value.SubmodelDescriptors[0].IdShort = wildcardDescriptorChild, data.name+"Child"
		}
		err := insertShellDescriptorFixture(ctx, f.db, value)
		require.NoError(t, err)
	}
	// Discovery has independent links. Its owner reference cannot stand in for the descriptor's keys.
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, wildcardDescriptorOther,
		[]types.ISpecificAssetID{discoveryAsset("fixtureOwner", "SeparateDiscoveryMember", "fixture-partner-a")}))
}

func TestSemanticShellDescriptorWildcardReadThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	seedWildcardDescriptorOwners(t, f)
	control, publisher, env, issue := wildcardDescriptorEnvironment(t, f)
	policy, err := publisher.ImportPolicyAndActivate(t.Context(), wildcardDescriptorPolicy(t, wildcardDescriptorRule()), "semantic-shell-descriptor-read")
	require.NoError(t, err)
	verifyWildcardDescriptorPublishedTargets(t, f, policy.VersionID)
	verifyWildcardDescriptorRejectedPolicies(t, control, publisher)
	for _, part := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(part, func(t *testing.T) {
			client := environmentReadClient{base: startPolicyService(t, processBinary(t, part), env), issue: issue}
			verifyWildcardDescriptorReads(t, client)
			if part == "digitaltwinregistryservice" {
				res := client.request(t, "partner", http.MethodGet, "/lookup/shells", nil, "")
				require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
			}
		})
	}
}

func wildcardDescriptorEnvironment(t *testing.T, f *scopeFixture) (*sql.DB, *abacpolicy.Repository, []string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, aud string, expiration time.Time) string {
		claims := map[string]any{"sub": actor, "iss": issuer, "aud": aud, "exp": expiration.Unix()}
		if bpn, found := map[string]any{"partner": "fixture-partner-a", "other": "fixture-partner-b", "empty": "", "space": " fixture-partner-a ", "whitespace": " ", "numeric": 42}[actor]; found {
			claims["Edc-Bpn"] = bpn
		}
		return sign(claims)
	}
	control, publisher, env := semanticDescriptorReadEnvironment(t, f, issuer)
	return control, publisher, env, issue
}

func semanticDescriptorReadEnvironment(t *testing.T, f *scopeFixture, issuer string) (*sql.DB, *abacpolicy.Repository, []string) {
	t.Helper()
	return semanticDescriptorEnvironment(t, f, issuer, false)
}

func semanticDescriptorEnvironment(t *testing.T, f *scopeFixture, issuer string, withWriter bool) (*sql.DB, *abacpolicy.Repository, []string) {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	scopes := f.split()
	logins := []string{f.protected}
	if withWriter {
		logins = append(logins, f.old)
		scopes[0].ProtectedWriters = []string{f.old}
	}
	keys := f.installReadKeys(t, logins...)
	scopes[0].StartupPublisher = f.alpha
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{f.reader}, []string{f.protected}, nil
	require.NoError(t, f.migrate(t, scopes...))
	control := f.service(t, f.alpha, "alpha")
	publisher, err := abacpolicy.NewRepository(control, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected),
		"RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected]))}
	if withWriter {
		env = append(env, "RLS_PV_PROTECTED_WRITER_DSN="+policyProcessDSN(f, f.old),
			"RLS_PV_WRITER_BINDING_KEY_FILE="+privateFile(t, dir, "writer.key", []byte(keys[f.old])))
	}
	return control, publisher, env
}

func verifyWildcardDescriptorPublishedTargets(t *testing.T, f *scopeFixture, version int64) {
	t.Helper()
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	for _, tc := range []struct {
		path, right string
		rows        int
	}{
		{"/shell-descriptors", "READ", 1}, {owner, "READ", 1},
		{owner + "/submodel-descriptors", "READ", 1}, {owner + "/submodel-descriptors/" + common.EncodeString(wildcardDescriptorChild), "READ", 1},
		{owner + "/unknown", "READ", 0}, {owner + "/submodel-descriptors/another/unknown", "READ", 0},
		{"/bulk/shell-descriptors", "READ", 0}, {"/query/shell-descriptors", "READ", 0}, {"/lookup/shells", "READ", 0}, {"/description", "READ", 0},
		{owner, "UPDATE", 0}, {"/shell-descriptors", "CREATE", 0}, {owner, "DELETE", 0},
	} {
		payload, err := json.Marshal(map[string]any{"scope": "alpha", "path": tc.path, "claims": map[string]string{"sub": "partner"}})
		require.NoError(t, err)
		dataset := dialect.From(goqu.Func("basyx_enforcement.applicable_rules", goqu.Cast(goqu.V(string(payload)), "jsonb"), version, tc.right)).Select(goqu.COUNT("*"))
		var rows int
		require.NoError(t, readRow(t, f.db, dataset, &rows))
		require.Equal(t, tc.rows, rows, "%s %s", tc.right, tc.path)
	}
}

func verifyWildcardDescriptorRejectedPolicies(t *testing.T, control *sql.DB, publisher *abacpolicy.Repository) {
	t.Helper()
	wrongRight := wildcardDescriptorRule()
	wrongRight["ACL"].(map[string]any)["RIGHTS"] = []string{"READ", "CREATE"}
	wrongScope := wildcardDescriptorRule()
	wrongScope["OBJECTS"] = []map[string]string{{"DESCRIPTOR": `$aasdesc("*")`}, {"ROUTE": "/lookup/shells"}}
	named := wildcardDescriptorRule()
	named["OBJECTS"] = []map[string]string{{"DESCRIPTOR": `$aasdesc("urn:fixture:named")`}}
	withScalarMask := wildcardDescriptorRule()
	withScalarMask["FILTER"] = map[string]any{"FRAGMENT": "$aasdesc#idShort", "CONDITION": map[string]bool{"$boolean": false}}
	cases := map[string][]byte{"wildcard-write": wildcardDescriptorPolicy(t, wrongRight), "mixed-objects": wildcardDescriptorPolicy(t, wrongScope),
		"named-object": wildcardDescriptorPolicy(t, named), "unsupported-scalar-mask": wildcardDescriptorPolicy(t, withScalarMask)}
	for name, raw := range cases {
		draft, err := publisher.ImportPolicy(t.Context(), raw, name)
		require.NoError(t, err)
		var failure *string
		query := dialect.Select(goqu.Func("basyx_enforcement.check_staged_policy", "alpha", draft.VersionID))
		require.NoError(t, readRow(t, control, query, &failure))
		require.NotNil(t, failure, name)
		require.Contains(t, *failure, "ENFORCEMENT-POLICY-", name)
		if name == "unsupported-scalar-mask" {
			require.Contains(t, *failure, "ENFORCEMENT-POLICY-FRAGMENT unqualified semantic Shell descriptor READ masks", name)
		}
		_, err = publisher.ActivatePolicy(t.Context(), draft.VersionID)
		require.Error(t, err, name)
	}
}

func verifyWildcardDescriptorReads(t *testing.T, client environmentReadClient) {
	t.Helper()
	for _, tc := range []struct {
		actor string
		want  []string
	}{
		{"partner", []string{wildcardDescriptorOwner, wildcardDescriptorPublic, wildcardDescriptorEmpty}},
		{"other", []string{wildcardDescriptorOther, wildcardDescriptorPublic, wildcardDescriptorEmpty}},
		{"missing", []string{wildcardDescriptorPublic, wildcardDescriptorEmpty}},
		{"empty", []string{wildcardDescriptorPublic, wildcardDescriptorEmpty}},
		{"space", []string{wildcardDescriptorPublic, wildcardDescriptorEmpty}},
		{"numeric", []string{wildcardDescriptorPublic, wildcardDescriptorEmpty}},
	} {
		r := client.request(t, tc.actor, http.MethodGet, "/shell-descriptors", nil, "")
		require.Equal(t, http.StatusOK, r.Status, string(r.Body))
		require.ElementsMatch(t, tc.want, wildcardDescriptorResultIDs(t, r.Body))
	}
	verifiedOwner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	child := verifiedOwner + "/submodel-descriptors/" + common.EncodeString(wildcardDescriptorChild)
	for _, path := range []string{verifiedOwner, child, verifiedOwner + "/submodel-descriptors"} {
		res := client.request(t, "partner", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		require.NotEmpty(t, res.Header.Get("ETag"))
		require.Contains(t, string(res.Body), "OwnerAChild")
	}
	for _, parent := range []string{wildcardDescriptorOther, "urn:fixture:missing-parent"} {
		path := "/shell-descriptors/" + common.EncodeString(parent)
		for _, suffix := range []string{"", "/submodel-descriptors", "/submodel-descriptors/" + common.EncodeString(wildcardDescriptorChild)} {
			res := client.request(t, "partner", http.MethodGet, path+suffix, nil, "")
			require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
			require.Empty(t, res.Header.Get("ETag"))
		}
	}
	empty := client.request(t, "missing", http.MethodGet, "/shell-descriptors/"+common.EncodeString(wildcardDescriptorEmpty)+"/submodel-descriptors", nil, "")
	require.Equal(t, http.StatusOK, empty.Status, string(empty.Body))
	require.Empty(t, wildcardDescriptorResultIDs(t, empty.Body))
}

func wildcardDescriptorResultIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var page struct {
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(body, &page))
	ids := make([]string, len(page.Result))
	for index, item := range page.Result {
		ids[index] = item.ID
	}
	return ids
}
