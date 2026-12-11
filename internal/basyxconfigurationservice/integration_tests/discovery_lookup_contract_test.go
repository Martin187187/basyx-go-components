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
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const lookupCommon = `[{"name":"part","value":"common"}]`

func discoveryAsset(name, value, subject string) types.ISpecificAssetID {
	a := types.NewSpecificAssetID(name, value)
	if subject != "" {
		a.SetExternalSubjectID(types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, subject)}))
	}
	return a
}

func seedDiscoveryLinks(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	storeShellDescriptorModels(t, f)
	links := [][]types.ISpecificAssetID{
		{discoveryAsset("part", "common", ""), discoveryAsset("badge", "private", "PUBLIC_READABLE"), discoveryAsset("globalAssetId", "urn:registry:asset:Third", "")},
		{discoveryAsset("part", "common", "BPN-TEST"), discoveryAsset("badge", "another", "PUBLIC_READABLE")},
		{discoveryAsset("part", "common", "PUBLIC_READABLE"), discoveryAsset("mark", "rare", "")},
		{discoveryAsset("part", "other", "PUBLIC_READABLE"), discoveryAsset("mark", "rare", "")},
	}
	semantic := types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, "urn:sem:parent")})
	nested := types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, "urn:sem:child")})
	semantic.SetReferredSemanticID(nested)
	links[0][0].SetSemanticID(semantic)
	links[0][0].SetSupplementalSemanticIDs([]types.IReference{nested, semantic})
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, "urn:entry:empty", nil))
	for i, id := range shellDescriptorIDs {
		require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, id, links[i]))
	}
}

func assetLookupPolicy(t *testing.T) []byte {
	t.Helper()
	rule := elementReadTestRule("partner", auth.AssetLinkLookupPattern)
	key := map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "Edc-Bpn"}}, map[string]string{"$field": shellDescriptorSubjectField}}}
	rule["FORMULA"] = map[string]any{"$and": []any{map[string]any{"$or": []any{rule["FORMULA"], elementReadTestRule("spaced", auth.AssetLinkLookupPattern)["FORMULA"]}}, map[string]any{"$or": []any{key, queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")}}}}
	narrow := elementReadTestRule("narrow", auth.AssetLinkLookupPattern)
	narrow["FORMULA"] = map[string]any{"$and": []any{narrow["FORMULA"], queryFieldEquals(shellDescriptorSubjectField, "BPN-TEST")}}
	rules := []any{elementReadTestRule("post-only", auth.AssetLinkLookupPattern), elementReadTestRule("get-only", auth.AssetIDLookupPattern)}
	for _, r := range []map[string]any{elementReadTestRule("all", auth.AssetLinkLookupPattern), rule, narrow} {
		r["OBJECTS"] = []any{map[string]string{"ROUTE": auth.AssetLinkLookupPattern}, map[string]string{"ROUTE": auth.AssetIDLookupPattern}}
		rules = append(rules, r)
	}
	rules = append(rules, discoveryPointRules()...)
	rules = append(rules, discoveryDeleteRule())
	rules = append(rules, discoveryFieldDeleteRules()...)
	rules = append(rules, discoveryPostRules()...)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return raw
}

type assetLookupServices struct {
	key                  []byte
	legacy, guarded, env []string
	issue                func(string, string, time.Time) string
	issuer               string
	fixture              *scopeFixture
}

func lookupServiceProfiles(t *testing.T) assetLookupServices {
	t.Helper()
	legacy, f := newFixture(t), newFixture(t)
	for _, db := range []*scopeFixture{legacy, f} {
		seedDiscoveryLinks(t, db)
		seedDiscoveryPostLinks(t, db)
		for _, service := range []string{"discoveryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
			require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(t.Context(), db.db, "urn:discovery:delete:"+service,
				[]types.ISpecificAssetID{discoveryAsset("delete-test", "delete-test", "BPN-TEST")}))
			for _, name := range []string{"match", "mismatch", "independent"} {
				key := "PUBLIC_READABLE"
				if name == "match" {
					key = "PUBLIC_READABLEs"
				}
				require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(t.Context(), db.db,
					"urn:discovery:field-delete:"+service+":"+name, []types.ISpecificAssetID{discoveryAsset("delete-test", name, key)}))
			}
		}
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	scopes := f.split()
	scopes[0].StartupPublisher = f.alpha
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{f.reader}, []string{f.protected}, nil
	scopes[0].ProtectedWriters = []string{f.old}
	require.NoError(t, f.migrate(t, scopes...))
	policy := assetLookupPolicy(t)
	repo, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = repo.ImportPolicyAndActivate(t.Context(), policy, "asset-lookup")
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, aud string, exp time.Time) string {
		claim := "BPN-TEST"
		if actor == "spaced" {
			claim = " BPN-TEST "
		}
		return sign(map[string]any{"sub": actor, "iss": issuer, "aud": aud, "exp": exp.Unix(), "Edc-Bpn": claim})
	}
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"ABAC_ENABLED=true", "REBAC_ENABLED=false", "ABAC_POLICY_SCOPE=alpha", "ABAC_MANAGEMENT_API_ENABLED=false", "BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	normal := []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()}
	guarded := []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_POLICY_FILE_IMPORT=never", "POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected), "RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "key", []byte(keys[f.protected]))}
	guarded = append(guarded, "RLS_PV_PROTECTED_WRITER_DSN="+policyProcessDSN(f, f.old), "RLS_PV_WRITER_BINDING_KEY_FILE="+privateFile(t, dir, "delete.key", []byte(keys[f.old])))
	key, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	return assetLookupServices{key: key, legacy: normal, guarded: guarded, env: env, issue: issue, issuer: issuer, fixture: f}
}

func encodedLookupURL(t *testing.T, query, body string) string {
	t.Helper()
	var documents []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &documents))
	params, err := url.ParseQuery(strings.TrimPrefix(query, "?"))
	require.NoError(t, err)
	for _, raw := range documents {
		params.Add("assetIds", common.EncodeString(string(raw)))
	}
	return auth.AssetIDLookupPattern + "?" + params.Encode()
}

func assetLookupWire(t *testing.T, api environmentReadClient, actor, query, body string, want []string, next string, omit bool) {
	t.Helper()

	expected := map[string]any{"paging_metadata": common.APIPagingMetadata(next)}
	if len(want) > 0 || !omit {
		if want == nil {
			want = []string{}
		}
		expected["result"] = want
	}
	raw, err := json.Marshal(expected)
	require.NoError(t, err)
	for _, res := range []testenv.HTTPResult{
		api.request(t, actor, http.MethodPost, auth.AssetLinkLookupPattern+query, []byte(body), ""),
		api.request(t, actor, http.MethodGet, encodedLookupURL(t, query, body), nil, ""),
	} {
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		require.JSONEq(t, string(raw), string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
	}
}

func checkAssetLookupWire(t *testing.T, client environmentReadClient, dtr bool) {
	t.Helper()
	ids := shellDescriptorIDs
	assetLookupWire(t, client, "all", "?limit=2", lookupCommon, ids[:2], ids[2], dtr)
	assetLookupWire(t, client, "all", "?limit=2&cursor="+common.EncodeString(ids[2]), lookupCommon, ids[2:3], "", dtr)
	assetLookupWire(t, client, "all", "", `[{"name":"mark","value":"rare"},{"name":"part","value":"common"},{"name":"part","value":"common"}]`, ids[2:3], "", dtr)
	assetLookupWire(t, client, "all", "", "[]", nil, "", dtr)
	assetLookupWire(t, client, "all", "?cursor="+common.EncodeString("urn:missing"), lookupCommon, nil, "", dtr)
	subjectWant, globalWant := ids[:3], []string{ids[0], ids[2]}
	if dtr {
		subjectWant, globalWant = ids[1:3], ids[2:3]
	}
	assetLookupWire(t, client, "partner", "", lookupCommon, subjectWant, "", dtr)
	spacedWant := ids[:3]
	if dtr {
		spacedWant = ids[2:3]
	}
	assetLookupWire(t, client, "spaced", "", lookupCommon, spacedWant, "", dtr)
	assetLookupWire(t, client, "all", "", `[{"name":"globalAssetId","value":"urn:registry:asset:Third"}]`, globalWant, "", dtr)
	assetLookupWire(t, client, "all", "", `[{"name":"part","value":"common"},{"name":"globalAssetId","value":"urn:registry:asset:Third"}]`, []string{ids[0], ids[2]}, "", dtr)
	assetLookupWire(t, client, "all", "?cursor="+common.EncodeString(ids[1]), `[{"name":"part","value":"common"},{"name":"mark","value":"rare"}]`, ids[2:3], "", dtr)
	for _, body := range []string{`{"wrong":1}`, `[{"name":"part"}]`, `[{"name":"part","value":"x","extra":3}]`} {
		got := client.request(t, "all", http.MethodPost, auth.AssetLinkLookupPattern, []byte(body), "")
		require.Equal(t, http.StatusBadRequest, got.Status, string(got.Body))
	}
}

func verifyEncodedLookupContract(t *testing.T, client environmentReadClient, dtr bool) {
	t.Helper()
	const complete = `[{"name":"part","value":"common","externalSubjectId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"unrelated-selector"}]}}]`
	withMetadata := client.request(t, "get-only", http.MethodGet, encodedLookupURL(t, "?limit=2", complete), nil, "")
	base := client.request(t, "all", http.MethodGet, encodedLookupURL(t, "?limit=2", lookupCommon), nil, "")
	require.Equal(t, http.StatusOK, withMetadata.Status, string(withMetadata.Body))
	require.JSONEq(t, string(base.Body), string(withMetadata.Body))
	for _, tc := range []struct {
		actor, method, path string
		body                []byte
	}{
		{"post-only", http.MethodGet, encodedLookupURL(t, "", lookupCommon), nil},
		{"get-only", http.MethodPost, auth.AssetLinkLookupPattern, []byte(lookupCommon)},
	} {
		got := client.request(t, tc.actor, tc.method, tc.path, tc.body, "")
		require.Equal(t, http.StatusForbidden, got.Status, string(got.Body))
	}
	for _, query := range []string{"?assetIds=***", "?assetIds=" + common.EncodeString(`{"name":"part"}`), "?assetIds=" + common.EncodeString(`{"name":"part","value":"common","unexpected":true}`)} {
		res := client.request(t, "all", http.MethodGet, auth.AssetIDLookupPattern+query, nil, "")
		require.Equal(t, http.StatusBadRequest, res.Status, string(res.Body))
		code := "DISC-400-GetAllAssetAdministrationShellIdsByAssetLink-BadRequest-assetIds"
		if dtr {
			code = "DTRDISC-400-GetAllAssetAdministrationShellIdsByAssetLink-BadRequest-BadRequest-DecodeAssetIds"
		}
		require.Contains(t, string(res.Body), code)
	}
	for _, tc := range []struct {
		key, value string
		status     int
	}{{"If-Match", "*", 200}, {"If-None-Match", "*", 200}, {"If-Match", `"stale"`, 412}} {
		headers := map[string]string{"Authorization": "Bearer " + client.issue("all", "environment-read", time.Now().Add(time.Hour)), tc.key: tc.value}
		res := testenv.DoHTTP(t, http.MethodGet, client.base+encodedLookupURL(t, "", lookupCommon), nil, headers)
		require.Equal(t, tc.status, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
	}
}

func discoveryDeleteRule() map[string]any {
	return map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{"DELETE"}, "ACCESS": "ALLOW"},
		"OBJECTS": []map[string]string{{"ROUTE": "/lookup/shells/*"}},
		"FORMULA": elementReadTestRule("point-delete", "/lookup/shells/*")["FORMULA"],
	}
}

func TestAssetLinkLookupOnOrdinaryServices(t *testing.T) {
	t.Parallel()
	setup := lookupServiceProfiles(t)
	services := []string{"discoveryservice", "aasenvironmentservice", "digitaltwinregistryservice"}
	for _, svc := range services {
		t.Run(svc, func(t *testing.T) {
			bin := processBinary(t, svc)
			var pair []environmentReadClient
			for profile, env := range [][]string{setup.legacy, setup.guarded} {
				client := environmentReadClient{base: startPolicyService(t, bin, slices.Concat(setup.env, env)), issue: setup.issue}
				pair = append(pair, client)
				dtr := svc == "digitaltwinregistryservice"
				checkAssetLookupWire(t, client, dtr)
				verifyEncodedLookupContract(t, client, dtr)
				anchor := "?cursor=" + common.EncodeString(shellDescriptorIDs[0])
				var want []string
				if profile == 0 {
					want = shellDescriptorIDs[1:2]
				}
				assetLookupWire(t, client, "narrow", anchor, lookupCommon, want, "", dtr)
				assetLookupWire(t, client, "narrow", "?cursor="+common.EncodeString("urn:missing"), lookupCommon, nil, "", dtr)
			}
			checkDiscoveryPointContract(t, pair[0], pair[1])
			checkDiscoveryDeleteContract(t, pair, "urn:discovery:delete:"+svc)
			checkDiscoveryPostContract(t, pair, svc)
		})
	}
	for _, svc := range services {
		t.Run(svc+"-field-writes", func(t *testing.T) {
			client := environmentReadClient{base: startPolicyService(t, processBinary(t, svc), slices.Concat(setup.env, setup.guarded)), issue: setup.issue}
			checkFieldDiscoveryPost(t, client, svc)
			checkDiscoveryFieldDeleteContract(t, client, "urn:discovery:field-delete:"+svc+":")
		})
	}
	checkAssetLookupGrants(t, setup)
	checkEncodedLookupBinding(t, setup)
	checkScopedDiscoveryDeletion(t, setup)
}

func checkAssetLookupGrants(t *testing.T, s assetLookupServices) {
	t.Helper()
	f := s.fixture
	for _, role := range []string{f.reader, f.protected} {
		db := f.service(t, role, "alpha")
		for _, table := range []string{"aas_identifier", "aas_descriptor", "specific_asset_id", "specific_asset_id_external_subject_id_reference_key"} {
			var raw bool
			require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_any_column_privilege", "public."+table, "SELECT,INSERT,UPDATE,REFERENCES")), &raw))
			require.False(t, raw, table)
		}
		for _, operation := range []string{"lookup_shells_by_asset_link()", "lookup_shells_by_asset_ids()", "read_discovery_asset_links()", "discovery_lookup_page(text,text)"} {
			var exe bool
			require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement."+operation, "EXECUTE")), &exe))
			require.Equal(t, role == f.protected && operation != "discovery_lookup_page(text,text)", exe)
		}
	}
	env := slices.Concat(s.env, s.guarded, []string{"REBAC_ENABLED=true"})
	var clients []environmentReadClient
	for _, component := range []string{"discoveryservice", "aasenvironmentservice"} {
		clients = append(clients, environmentReadClient{base: startPolicyService(t, processBinary(t, component), env), issue: s.issue})
	}
	dtr := environmentReadClient{base: startPolicyService(t, processBinary(t, "digitaltwinregistryservice"), env), issue: s.issue}
	verify := func(visible bool) {
		t.Helper()
		var want []string
		if visible {
			want = shellDescriptorIDs[2:3]
		}
		for _, client := range clients {
			assetLookupWire(t, client, "relationship", "", lookupCommon, want, "", false)
			point := client.request(t, "relationship", http.MethodGet, discoveryPointPath(shellDescriptorIDs[2]), nil, "")
			if visible {
				require.Equal(t, http.StatusOK, point.Status, string(point.Body))
				require.NotEmpty(t, point.Header.Get("ETag"))
			} else {
				require.Equal(t, http.StatusForbidden, point.Status, string(point.Body))
				require.Empty(t, point.Header.Get("ETag"))
			}
		}
		denied := dtr.request(t, "relationship", http.MethodPost, auth.AssetLinkLookupPattern, []byte(lookupCommon), "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		p := dtr.request(t, "relationship", http.MethodGet, discoveryPointPath(shellDescriptorIDs[2]), nil, "")
		require.Equal(t, http.StatusForbidden, p.Status, string(p.Body))
	}
	var target, source string
	require.NoError(t, readRow(t, f.db, dialect.From("aas_identifier").Select("auth_uuid").Where(goqu.C("aasid").Eq(shellDescriptorIDs[2])), &target))
	require.NoError(t, readRow(t, f.db, dialect.From("descriptor").Join(goqu.T("aas_descriptor"), goqu.On(goqu.I("descriptor.id").Eq(goqu.I("aas_descriptor.descriptor_id")))).Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(shellDescriptorIDs[2])), &source))
	grantTo := func(db *sql.DB, kind, id string) rebac.Grant {
		t.Helper()
		g := grant(rebac.ResourceKey(kind, id))
		g.SubjectIssuer, g.SubjectName, g.Relation = s.issuer, "relationship", "viewer"
		g.SubjectKey = rebac.UserKey(s.issuer, g.SubjectName)
		require.True(t, insertGrant(t, db, g))
		return g
	}
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	verify(false)
	grantTo(beta, rebac.TypeAssetLinks, target)
	verify(false)
	direct := grantTo(alpha, rebac.TypeAssetLinks, target)
	verify(true)
	pageGrants := make([]rebac.Grant, 0, 2)
	for _, id := range shellDescriptorIDs[:2] {
		var uid string
		require.NoError(t, readRow(t, f.db, dialect.From("aas_identifier").Select("auth_uuid").Where(goqu.C("aasid").Eq(id)), &uid))
		pageGrants = append(pageGrants, grantTo(alpha, rebac.TypeAssetLinks, uid))
	}
	for _, client := range clients {
		assetLookupWire(t, client, "relationship", "?limit=1", lookupCommon, shellDescriptorIDs[:1], shellDescriptorIDs[1], false)
	}
	removeTestGrant(t, alpha, pageGrants[1])
	for _, client := range clients {
		assetLookupWire(t, client, "relationship", "?limit=1&cursor="+common.EncodeString(shellDescriptorIDs[1]), lookupCommon, nil, "", false)
	}
	removeTestGrant(t, alpha, pageGrants[0])
	removeTestGrant(t, alpha, direct)
	verify(false)
	inherited := grantTo(alpha, rebac.TypeAASDescriptor, source)
	stmt, args, err := dialect.Insert("rebac_derivation").Rows(goqu.Record{"object_type": rebac.TypeAssetLinks, "object_uuid": target, "source_type": rebac.TypeAASDescriptor, "source_uuid": source}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = alpha.ExecContext(t.Context(), stmt, args...)
	require.NoError(t, err)
	verify(true)
	removeTestGrant(t, alpha, inherited)
	verify(false)
}

func checkEncodedLookupBinding(t *testing.T, s assetLookupServices) {
	t.Helper()
	f := s.fixture
	role := f.service(t, f.protected, "alpha")
	links := []map[string]string{{"name": "part", "value": "common"}}
	for _, tc := range []struct{ method, path, operation, token string }{
		{"GET", auth.AssetIDLookupPattern, "basyx_enforcement.lookup_shells_by_asset_link", common.EncodeString(`{"name":"part","value":"common"}`)},
		{"POST", auth.AssetLinkLookupPattern, "basyx_enforcement.lookup_shells_by_asset_ids", ""},
		{"GET", auth.AssetIDLookupPattern, "basyx_enforcement.lookup_shells_by_asset_ids", common.EncodeString(`{"name":"part","value":"other"}`)},
	} {
		tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		selection := map[string]any{"profile": "discovery", "links": links}
		if tc.token != "" {
			selection["assetIds"] = []string{tc.token}
		}
		bindReadTestEnvelope(t, tx, s.key, map[string]any{"scope": "alpha", "method": tc.method, "path": tc.path, "identifier": "", "elementPath": "", "assetLookup": selection, "limit": 2, "claims": map[string]string{"sub": "all"}, "subjectKeys": []string{}})
		query, args, err := dialect.Select(goqu.Func(tc.operation)).ToSQL()
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), query, args...)
		require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
		require.NoError(t, tx.Rollback())
	}
}
