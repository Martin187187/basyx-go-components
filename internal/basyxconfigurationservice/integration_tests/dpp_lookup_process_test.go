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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const dppLookupPolicy = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByProductIds"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"viewer"}]}},{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dppsByProductIds"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"masked"}]},"FILTERLIST":[{"FRAGMENT":"$sme.digitalProductPassportId#value","CONDITION":{"$boolean":false}}]}]}}`

func TestDPPProductLookupOnRestrictedService(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, policy string }{{"value_mask", dppLookupPolicy}, {"whole_identifier_element", structuralDPPPolicy()}} {
		t.Run(tc.name, func(t *testing.T) { compareRestrictedDPPReads(t, tc.policy) })
	}
}

func structuralDPPPolicy() string {
	return strings.Replace(dppLookupPolicy, "digitalProductPassportId#value", "digitalProductPassportId", 1)
}

func compareRestrictedDPPReads(t *testing.T, policy string) {
	t.Helper()
	reference := newFixture(t)
	f := newFixture(t)
	for _, fixture := range []*scopeFixture{reference, f} {
		require.NoError(t, fixture.executeFixture(t.Context(), fixture.db, "product_id_lookup"))
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := f.installSigningKey(t, f.protected)
	dir := t.TempDir()
	file := privateFile(t, dir, "rules.json", []byte(policy))
	scopes := []scope{{Name: "joint", Logins: []string{f.alpha}, Controllers: []string{f.reader}, DPPReaders: []string{f.protected}, DPPPolicyFile: file, StartupPublisher: f.alpha}}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	issuer, token := recorderTestIdentity(t)
	legacy, guarded := startDPPLookupPair(t, reference, f, dir, file, issuer, key, false)
	body := []byte(`{"productIds":["product-3","product-2","product-1","product-1","product-4","product-5","product-6","missing"]}`)
	read := func(url, subject, query string) testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodPost, url+"/v1/dppsByProductIds"+query, body, map[string]string{"Authorization": "Bearer " + token(subject, "passport", time.Now().Add(time.Hour))})
	}
	for _, tc := range []struct {
		subject, query string
		ids            []string
		cursor         string
	}{
		{"viewer", "", []string{"passport-3", "passport-A"}, ""},
		{"viewer", "?limit=1", []string{"passport-3"}, "passport-3"},
		{"viewer", "?limit=1&cursor=passport-3", []string{"passport-A"}, ""},
		{"viewer", "?limit=1&cursor=zz", []string{}, ""},
		{"masked", "", []string{}, ""},
	} {
		ref := read(legacy, tc.subject, tc.query)
		res := read(guarded, tc.subject, tc.query)
		require.Equal(t, http.StatusOK, ref.Status, string(ref.Body))
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		require.JSONEq(t, string(ref.Body), string(res.Body))
		var page struct {
			Items  []string
			Cursor string
		}
		require.NoError(t, json.Unmarshal(res.Body, &page))
		require.Equal(t, tc.ids, page.Items)
		require.Equal(t, tc.cursor, page.Cursor)
	}
	for _, endpoint := range []string{legacy, guarded} {
		res := read(endpoint, "outsider", "")
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	bound, err := sql.Open("pgx", policyProcessDSN(f, f.protected))
	require.NoError(t, err)
	defer func() { _ = bound.Close() }()
	for _, name := range []string{"public.aas", "public.abac_policy_versions", "public.property_element", "basyx_enforcement.request_key"} {
		var anyRaw bool
		require.NoError(t, readRow(t, bound, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, name, "SELECT,INSERT,UPDATE")), &anyRaw))
		require.False(t, anyRaw)
	}
	require.Error(t, readRow(t, bound, dialect.Select(goqu.Func("basyx_enforcement.dpp_ids_by_product_ids", "", "")), new(string)))
	assertDPPReadEnvelope(t, f, bound, key, issuer)
	publish, err := abacpolicy.NewRepository(f.service(t, f.alpha, "joint"), "joint", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publish.ImportPolicyAndActivate(t.Context(), []byte(allowedProcessPolicy), "replace-file-policy")
	require.NoError(t, err)
	res := read(guarded, "viewer", "")
	require.Equal(t, http.StatusServiceUnavailable, res.Status, string(res.Body))
}

func assertDPPReadEnvelope(t *testing.T, f *scopeFixture, bound *sql.DB, key []byte, issuer string) {
	t.Helper()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.C("service_scope").Eq("joint"), goqu.C("status").Eq("active")), &revision))
	for _, tc := range []struct {
		scope, method, path, subject string
		revision                     int64
		code                         string
	}{
		{"joint", "GET", "/v1/dppsByProductIds", "viewer", revision, "ENFORCEMENT-DPP-REQUEST"},
		{"beta", "POST", "/v1/dppsByProductIds", "viewer", revision, "ENFORCEMENT-DPP-REQUEST"},
		{"joint", "POST", "/v1/dpps", "viewer", revision, "ENFORCEMENT-DPP-REQUEST"},
		{"joint", "POST", "/v1/dppsByProductIds", "viewer", revision + 1, "ENFORCEMENT-DPP-REVISION"},
		{"joint", "POST", "/v1/dppsByProductIds", "outsider", revision, "ENFORCEMENT-DPP-DENIED"},
	} {
		tx, err := bound.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		require.NoError(t, err)
		body, signature := signReadTestEnvelope(t, tx, key, map[string]any{"method": tc.method, "path": tc.path, "scope": tc.scope, "dppRevision": tc.revision, "subjectKeys": []string{},
			"claims": map[string]string{"sub": tc.subject, "iss": issuer}, "productIDs": []string{"product-3"}, "limit": 1})
		q, args, err := dialect.Select(goqu.Func("basyx_enforcement.dpp_ids_by_product_ids", body, signature)).Prepared(true).ToSQL()
		require.NoError(t, err)
		require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, args...).Scan(new(string)), tc.code)
		require.NoError(t, tx.Rollback())
	}
}

func TestScopedDPPProductLookupAggregatesAASRelationships(t *testing.T) {
	legacy := newFixture(t)
	f := newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, f} {
		require.NoError(t, fixture.executeFixture(t.Context(), fixture.db, "product_id_lookup"))
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := f.installSigningKey(t, f.protected)
	dir := t.TempDir()
	path := privateFile(t, dir, "rules.json", []byte(structuralDPPPolicy()))
	scopes := f.split()
	scopes[0].Name = "joint"
	scopes[0].Readers = nil
	scopes[0].Controllers = []string{f.reader}
	scopes[0].DPPReaders = []string{f.protected}
	scopes[0].DPPPolicyFile = path
	scopes[0].StartupPublisher = f.alpha
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha"}}))
	issuer, token := recorderTestIdentity(t)
	bound := f.service(t, f.alpha, "joint")
	legacyGrant := seedPassportGrants(t, legacy.db, issuer)
	guardedGrant := seedPassportGrants(t, bound, issuer)
	other := f.service(t, f.beta, "beta")
	cross := guardedGrant
	cross.SubjectKey = rebac.Principal{Issuer: issuer, Subject: "cross-only"}.UserKey()
	cross.SubjectName = "cross-only"
	require.True(t, insertGrant(t, other, cross))
	ref, strict := startDPPLookupPair(t, legacy, f, dir, path, issuer, key, true)
	read := func(url, subject string, body []byte) testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodPost, url+"/v1/dppsByProductIds", body, map[string]string{"Authorization": "Bearer " + token(subject, "passport", time.Now().Add(time.Hour))})
	}
	body := []byte(`{"productIds":["product-3","product-2","product-1","product-4","product-5"]}`)
	for _, tc := range []struct {
		sub    string
		ids    []string
		status int
	}{
		{"outsider", nil, 403}, {"cross-only", nil, 403}, {"borrower", []string{"passport-3"}, 200}, {"unrelated", []string{}, 200}, {"masked", []string{}, 200},
		{"repo-admin", []string{"passport-3", "passport-A"}, 200}, {"viewer", []string{"passport-3", "passport-A"}, 200},
	} {
		a, b := read(ref, tc.sub, body), read(strict, tc.sub, body)
		require.Equal(t, tc.status, a.Status, "%s: %s", tc.sub, string(a.Body))
		require.Equal(t, tc.status, b.Status, "%s: %s", tc.sub, string(b.Body))
		if tc.status == http.StatusOK {
			var page struct{ Items []string }
			require.JSONEq(t, string(a.Body), string(b.Body))
			require.NoError(t, json.Unmarshal(b.Body, &page))
			require.Equal(t, tc.ids, page.Items)
		}
	}
	for _, url := range []string{ref, strict} {
		res := read(url, "outsider", []byte("{"))
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	for _, pair := range []struct {
		db    *sql.DB
		grant rebac.Grant
	}{{legacy.db, legacyGrant}, {bound, guardedGrant}} {
		q, args, err := dialect.Delete("rebac_grant").Where(goqu.C("object_key").Eq(pair.grant.ObjectKey), goqu.C("subject_key").Eq(pair.grant.SubjectKey)).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = pair.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	for _, url := range []string{ref, strict} {
		res := read(url, "borrower", body)
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
}

func startDPPLookupPair(t *testing.T, reference, guarded *scopeFixture, dir, file, issuer string, key []byte, relationships bool) (string, string) {
	t.Helper()
	env := dppProcessEnvironment(t, dir, file, issuer, relationships)
	bin := processBinary(t, "dppapiservice")
	legacy := startPolicyService(t, bin, slices.Concat(env, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + reference.url.String()}))
	return legacy, startRestrictedDPPAt(t, guarded, dir, env, key, policyProcessDSN(guarded, guarded.protected))
}

func dppProcessEnvironment(t *testing.T, dir, file, issuer string, relationships bool) []string {
	t.Helper()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "passport"}})
	require.NoError(t, err)
	return []string{"ABAC_ENABLED=true", "REBAC_ENABLED=" + strconv.FormatBool(relationships), "ABAC_POLICY_SCOPE=joint", "ABAC_MODELPATH=" + file,
		"BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "ABAC_MANAGEMENT_API_ENABLED=false"}
}

func startRestrictedDPPAt(t *testing.T, f *scopeFixture, dir string, env []string, key []byte, readerDSN string) string {
	t.Helper()
	return startPolicyService(t, processBinary(t, "dppapiservice"), slices.Concat(env, []string{"RLS_PV_ENABLED=true", "POSTGRES_DSN=" + policyProcessDSN(f, f.reader),
		"RLS_PV_DPP_READER_DSN=" + readerDSN, "RLS_PV_DPP_READER_BINDING_KEY_FILE=" + privateFile(t, dir, "dpp.key", []byte(hex.EncodeToString(key)))}))
}

func seedPassportGrants(t *testing.T, db *sql.DB, issuer string) rebac.Grant {
	t.Helper()
	var scoped rebac.Grant
	for _, tc := range []struct{ subject, target, relation string }{{"borrower", "3", "viewer"}, {"unrelated", "4", "viewer"}, {"masked", "3", "viewer"}, {"repo-admin", "", "admin"}} {
		key := "repository:aas"
		if tc.target != "" {
			var uid string
			require.NoError(t, readRow(t, db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq("urn:product-lookup:shell:"+tc.target)), &uid))
			key = "aas:" + uid
		}
		g := grant(key)
		g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = tc.subject, issuer, rebac.Principal{Issuer: issuer, Subject: tc.subject}.UserKey(), tc.relation
		require.True(t, insertGrant(t, db, g))
		if tc.subject == "borrower" {
			scoped = g
		}
	}
	return scoped
}

func TestRestrictedDPPStructuralMaskRequiresQualification(t *testing.T) {
	f := newFixture(t)
	f.installSigningKey(t, f.protected)
	dir := t.TempDir()
	for _, tc := range []struct{ name, policy string }{
		{"concept_description", strings.ReplaceAll(structuralDPPPolicy(), "/v1/dppsByProductIds", "/query/concept-descriptions")},
		{"wildcard", strings.ReplaceAll(structuralDPPPolicy(), "/v1/dppsByProductIds", "/*")},
		{"combined", strings.ReplaceAll(structuralDPPPolicy(), `{"ROUTE":"/v1/dppsByProductIds"}`, `{"ROUTE":"/v1/dppsByProductIds"},{"ROUTE":"/submodels/*"}`)},
		{"other_element", strings.ReplaceAll(structuralDPPPolicy(), "$sme.digitalProductPassportId", "$sme.otherElement")},
	} {
		file := privateFile(t, dir, tc.name+".json", []byte(tc.policy))
		_, err := abacpolicy.ReadDPPFile(file, chi.NewRouter(), "")
		require.NoError(t, err, tc.name)
		s := scope{Name: "joint", Logins: []string{f.alpha}, DPPReaders: []string{f.protected}, DPPPolicyFile: file}
		require.ErrorContains(t, f.migrateManifest(t, map[string]any{"scopes": []scope{s}, "archivedPolicyScopes": []string{"alpha", "beta"}}), "ENFORCEMENT-POLICY-FRAGMENT", tc.name)
	}
	invalid := privateFile(t, dir, "invalid.json", []byte(strings.Replace(dppLookupPolicy, "digitalProductPassportId#value", "digitalProductPassportId#idShort", 1)))
	_, err := abacpolicy.ReadDPPFile(invalid, chi.NewRouter(), "")
	require.ErrorContains(t, err, "QUERY-FILTER-MANDATORY")
}

func TestExistingActivePolicyIsQualifiedBeforeCutover(t *testing.T) {
	f := newFixture(t)
	repo, err := abacpolicy.NewRepository(f.db, "joint", chi.NewRouter(), "")
	require.NoError(t, err)
	ineligible := strings.ReplaceAll(structuralDPPPolicy(), "/v1/dppsByProductIds", "/*")
	path := privateFile(t, t.TempDir(), "access-rules.json", []byte(ineligible))
	f.installSigningKey(t, f.protected)
	dpp := scope{Name: "joint", Logins: []string{f.alpha}, DPPReaders: []string{f.protected}, DPPPolicyFile: path}
	admin := scope{Name: "joint", Logins: []string{f.alpha}, PolicyAdmins: []string{f.protected}}
	manifest := func(binding scope) map[string]any {
		return map[string]any{"scopes": []scope{binding}, "archivedPolicyScopes": []string{"alpha", "beta"}}
	}
	reject := func(t *testing.T, binding scope) {
		t.Helper()
		require.ErrorContains(t, f.migrateManifest(t, manifest(binding)), "ENFORCEMENT-POLICY-FRAGMENT")
		var mode string
		require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &mode))
		require.Equal(t, common.EnforcementLegacy, mode)
		require.Zero(t, rowCount(t, f.db, "basyx_enforcement.dpp_file_source"))
	}
	t.Run("empty_scope_admin_and_invalid_file", func(t *testing.T) {
		withFile := admin
		withFile.DPPPolicyFile = path
		reject(t, withFile)
	})
	_, err = repo.ImportPolicyAndActivate(t.Context(), []byte(ineligible), "existing incompatible release policy")
	require.NoError(t, err)
	t.Run("existing_DPP_file", func(t *testing.T) { reject(t, dpp) })
	t.Run("existing_admin_policy", func(t *testing.T) { reject(t, admin) })
	_, err = repo.ImportPolicyAndActivate(t.Context(), []byte(structuralDPPPolicy()), "existing compatible DPP file")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(structuralDPPPolicy()), 0600))
	t.Run("structural_selector_without_file_registration", func(t *testing.T) { reject(t, admin) })
	require.NoError(t, f.migrateManifest(t, manifest(dpp)))
}
