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
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const lookupDPPID = "urn:pilot:metadata:1"
const lookupProductID = "https://example.test/1+2%3F"
const aliasedTypedDPPID = "urn:pilot:aliased-typed-content"
const aliasedTypedProductID = "urn:pilot:aliased-typed-product"

func seedSinglePassport(t *testing.T, endpoint, passport, product string, withContent bool) {
	t.Helper()
	extra := map[string]any{}
	if withContent {
		extra["contentSpecificationIds"] = []string{"urn:spec:technical"}
		extra["technicalData"] = map[string]any{"manufacturerName": "Acme"}
	}
	seedDPPWithHeader(t, endpoint, passport, product, extra)
}

func seedAliasedTypedPassport(t *testing.T, endpoint string) {
	t.Helper()
	var content map[string]any
	require.NoError(t, json.Unmarshal([]byte(exactStockProductPayload), &content))
	seedDPPWithHeader(t, endpoint, aliasedTypedDPPID, aliasedTypedProductID, map[string]any{
		"contentSpecificationIds": []string{"urn:spec:technical"},
		"technicalData":           content["urn:example:semantic:technical-data"],
	})
}

func seedDPPWithHeader(t *testing.T, endpoint, passport, product string, extra map[string]any) {
	t.Helper()
	doc := map[string]any{"digitalProductPassportId": passport, "uniqueProductIdentifier": product, "granularity": "Item", "dppSchemaVersion": "1.0.0", "dppStatus": "active", "lastUpdate": "2026-07-02T03:04:05.123456+05:45", "economicOperatorId": "operator-123"}
	maps.Copy(doc, extra)
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	got := testenv.DoHTTP(t, http.MethodPost, endpoint+"/v1/dpps", b, nil)
	require.Equal(t, 201, got.Status, string(got.Body))
}

func seedSingleProductGrants(t *testing.T, db *sql.DB, issuer string) {
	t.Helper()
	var aas, meta string
	require.NoError(t, readRow(t, db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(lookupDPPID)), &aas))
	require.NoError(t, readRow(t, db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(lookupDPPID+"/submodels/DppMetadata")), &meta))
	var twin string
	require.NoError(t, readRow(t, db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq("urn:pilot:twin:a/submodels/DppMetadata")), &twin))
	for _, tc := range []struct{ sub, key, rel string }{
		{"oneTwin", "submodel:" + twin, "viewer"}, {"shell", "aas:" + aas, "viewer"}, {"owner", "submodel:" + meta, "owner"}, {"maskedBoth", "submodel:" + meta, "viewer"}, {"maskedBoth", "aas:" + aas, "viewer"},
		{"maskedMeta", "submodel:" + meta, "viewer"}, {"maskedShell", "aas:" + aas, "viewer"},
		{"hiddenIDBoth", "submodel:" + meta, "viewer"}, {"hiddenIDBoth", "aas:" + aas, "viewer"},
		{"hiddenIDMeta", "submodel:" + meta, "viewer"}, {"hiddenIDShell", "aas:" + aas, "viewer"}, {"meta", "submodel:" + meta, "viewer"},
		{"both", "aas:" + aas, "viewer"}, {"both", "submodel:" + meta, "viewer"},
		{"listMaskAdmin", "repository:aas", "admin"}, {"listMaskAdmin", "repository:submodel", "admin"}, {"shelladmin", "repository:aas", "admin"}, {"bothadmin", "repository:aas", "admin"}, {"bothadmin", "repository:submodel", "admin"},
	} {
		g := grant(tc.key)
		g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = tc.sub, issuer, rebac.Principal{Issuer: issuer, Subject: tc.sub}.UserKey(), tc.rel
		require.True(t, insertGrant(t, db, g))
	}
}

func TestSingleProductPassportVisibilityOnOrdinaryService(t *testing.T) {
	// This test uses the physical standby shared by all fixture databases.
	legacy, f := newFixture(t), newFixture(t)
	bin := processBinary(t, "dppapiservice")
	for index, fixture := range []*scopeFixture{legacy, f} {
		t.Run([]string{"seed_legacy", "seed_candidate"}[index], func(t *testing.T) {
			seed := startPolicyService(t, bin, []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + fixture.url.String()})
			seedSinglePassport(t, seed, lookupDPPID, lookupProductID, false)
			seedSinglePassport(t, seed, escapedDPPID, "direct-escaped", false)
			seedDPPWithHeader(t, seed, specificationDPPID, "ordered-specifications", map[string]any{"contentSpecificationIds": specificationIDs})
			setDirectMemberRevision(t, fixture.db, "aas", specificationDPPID, 53)
			setDirectMemberRevision(t, fixture.db, "submodel", specificationDPPID+"/submodels/DppMetadata", 87)
			seedSinglePassport(t, seed, "urn:pilot:twin:a", "ambiguous", false)
			seedSinglePassport(t, seed, "urn:pilot:twin:b", "ambiguous", false)
			seedSinglePassport(t, seed, "urn:pilot:content", "content", true)
			seedAliasedTypedPassport(t, seed)
			seedSinglePassport(t, seed, "urn:pilot:custom", "custom", false)
			seedSinglePassport(t, seed, "urn:pilot:reserved", "reserved", false)
			seedSinglePassport(t, seed, "urn:pilot:numeric", "numeric", false)
			seedCustomDPPHeader(t, fixture)
			seedSinglePassport(t, seed, "urn:pilot:public-passport", "alternate-owner", false)
			q, args, err := dialect.Update("aas").Set(goqu.Record{"aas_id": "urn:pilot:external-shell"}).Where(goqu.C("aas_id").Eq("urn:pilot:public-passport")).Prepared(true).ToSQL()
			require.NoError(t, err)
			_, err = fixture.db.ExecContext(t.Context(), q, args...)
			require.NoError(t, err)
		})
	}
	issuer, token := recorderTestIdentity(t)
	dir := t.TempDir()
	rules := singleProductPolicy(t)
	file := privateFile(t, dir, "rules.json", []byte(rules))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	key, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	scopes := f.split()
	scopes[0].Name = "joint"
	scopes[0].Managers = []string{f.old}
	scopes[0].Readers = nil
	scopes[0].Controllers = []string{f.reader}
	scopes[0].DPPReaders = []string{f.protected}
	scopes[0].StartupPublisher = f.alpha
	scopes[0].DPPPolicyFile = file
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha"}}))
	seedSingleProductGrants(t, legacy.db, issuer)
	seedSingleProductGrants(t, f.service(t, f.alpha, "joint"), issuer)
	outside := grant("repository:aas")
	outside.SubjectName, outside.SubjectIssuer, outside.SubjectKey, outside.Relation = "cross", issuer, rebac.Principal{Issuer: issuer, Subject: "cross"}.UserKey(), "admin"
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), outside))
	ref, guard := startDPPLookupPair(t, legacy, f, dir, file, issuer, key, true)
	for _, tc := range []struct {
		sub, product, query string
		status              int
	}{
		{"viewer", lookupProductID, "", 200}, {"viewer", lookupProductID, "?representation=full", 200}, {"viewer", lookupProductID, "?representation=bogus", 400},
		{"union", lookupProductID, "", 200}, {"oneTwin", "ambiguous", "", 200}, {"viewer", "alternate-owner", "", 200}, {"viewer", "ambiguous", "", 409}, {"viewer", "missing", "", 404}, {"masked", lookupProductID, "", 200},
		{"maskedBoth", lookupProductID, "", 200}, {"maskedMeta", lookupProductID, "", 200}, {"maskedShell", lookupProductID, "", 200},
		{"hiddenIDBoth", lookupProductID, "", 200}, {"hiddenIDMeta", lookupProductID, "", 200}, {"hiddenIDShell", lookupProductID, "", 404}, {"hiddenID", lookupProductID, "", 404}, {"hiddenDate", lookupProductID, "", 200}, {"outsider", lookupProductID, "", 403}, {"cross", lookupProductID, "", 403}, {"shell", lookupProductID, "", 404}, {"meta", lookupProductID, "", 404}, {"both", lookupProductID, "", 200},
		{"shelladmin", lookupProductID, "", 404}, {"bothadmin", lookupProductID, "", 200}, {"shell", "missing", "", 404},
	} {
		t.Run(tc.sub+tc.product+tc.query, func(t *testing.T) {
			path := "/v1/dppsByProductId/" + url.PathEscape(tc.product) + tc.query
			headers := map[string]string{"Authorization": "Bearer " + token(tc.sub, "passport", time.Now().Add(time.Hour)), "If-None-Match": `"unused"`}
			a := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
			b := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
			require.Equal(t, tc.status, a.Status, string(a.Body))
			require.Equal(t, tc.status, b.Status, string(b.Body))
			require.Empty(t, a.Header.Get("ETag"))
			require.Equal(t, a.Header.Get("ETag"), b.Header.Get("ETag"))
			if tc.status != 200 {
				resp := func(data []byte) *httptest.ResponseRecorder {
					r := httptest.NewRecorder()
					_, err := r.Write(data)
					require.NoError(t, err)
					return r
				}
				require.Equal(t, errorWithoutTimestamps(t, resp(a.Body)), errorWithoutTimestamps(t, resp(b.Body)))
				return
			}
			require.JSONEq(t, string(a.Body), string(b.Body))
			var doc map[string]any
			require.NoError(t, json.Unmarshal(b.Body, &doc))
			expected := lookupDPPID
			if tc.sub == "oneTwin" {
				expected = "urn:pilot:twin:a"
			}
			if tc.product == "alternate-owner" {
				expected = "urn:pilot:public-passport"
			}
			require.Equal(t, expected, doc["digitalProductPassportId"])
			if tc.sub == "hiddenDate" {
				require.NotContains(t, doc, "lastUpdate")
			} else {
				value, err := time.Parse(time.RFC3339Nano, doc["lastUpdate"].(string))
				require.NoError(t, err)
				require.Equal(t, "2026-07-01T21:19:05.123456Z", value.UTC().Format(time.RFC3339Nano))
			}
			if tc.sub == "masked" || tc.sub == "maskedShell" {
				require.NotContains(t, doc, "economicOperatorId")
			}
		})
	}
	headers := map[string]string{"Authorization": "Bearer " + token("viewer", "passport", time.Now().Add(time.Hour))}
	verifySingleAliasedDPPSection(t, ref, guard, "urn:pilot:content", "content", "Acme", headers)
	verifySingleAliasedDPPSection(t, ref, guard, aliasedTypedDPPID, aliasedTypedProductID, "https://example.test/manual.pdf", headers)
	verifyCompleteDPPIdentifierRules(t, ref, guard, token)
	verifyCustomDPPHeader(t, ref, guard, token)
	verifySpecificationHeader(t, ref, guard, token)
	verifyMalformedSpecification(t, legacy, f, ref, guard, token)
	verifyEmptySpecificationList(t, legacy, f, ref, guard, token("viewer", "passport", time.Now().Add(time.Hour)))
	verifyDirectDPPRead(t, legacy, f, ref, guard, token)
	verifyDirectDPPBinding(t, f, key, issuer)
	t.Run("physical_standby_rechecks_mask_after_revocation", func(t *testing.T) {
		verifyDPPMaskOnStandby(t, f, file, issuer, key, token("standbyMask", "passport", time.Now().Add(time.Hour)))
	})
	verifyDPPPeerGrant(t, f, legacy, dir, issuer, keys[f.old], ref, guard, token)
	verifyDPPProductBinding(t, f, key, issuer)
	verifyDPPReaderRoleDrift(t, f)
	verifyRepeatedDPPReference(t, legacy, f, ref, guard, token("viewer", "passport", time.Now().Add(time.Hour)))
	verifyDPPStoredReferences(t, legacy, f, ref, guard, token("viewer", "passport", time.Now().Add(time.Hour)))
}

func verifySingleAliasedDPPSection(t *testing.T, ref, guard, id, product, value string, headers map[string]string) {
	t.Helper()
	direct := "/v1/dpps/" + url.PathEscape(id)
	for _, endpoint := range []string{"/v1/dppsByProductId/" + url.PathEscape(product), direct} {
		for _, representation := range []string{"compressed", "full"} {
			path := endpoint + "?representation=" + representation
			legacy := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
			protected := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
			require.Equal(t, http.StatusOK, legacy.Status, string(legacy.Body))
			require.Equal(t, legacy.Status, protected.Status, string(protected.Body))
			require.Equal(t, legacy.Body, protected.Body)
			require.Contains(t, string(protected.Body), "urn:spec:technical")
			require.Contains(t, string(protected.Body), value)
			if endpoint == direct {
				require.NotEmpty(t, legacy.Header.Get("ETag"))
			} else {
				require.Empty(t, legacy.Header.Get("ETag"))
			}
			require.Equal(t, legacy.Header.Get("ETag"), protected.Header.Get("ETag"))
		}
	}
}

func singleProductPolicy(t *testing.T) string {
	t.Helper()
	const route = "/v1/dppsByProductId/*"
	rules := []map[string]any{elementReadTestRule("viewer", route), elementReadTestRule("hideAllValues", route, "$sme#value")}
	for _, pair := range []struct{ sub, fragment string }{
		{"listMaskAdmin", "contentSpecificationIds#value"}, {"listMask", "contentSpecificationIds#value"}, {"standbyMask", "economicOperatorId#value"}, {"customMask", "ExtraReading#value"}, {"hideURL", "url#value"}, {"hideValue", "value#value"}, {"hideType", "contentType#value"}, {"oneTwin", "digitalProductPassportId"}, {"union", "economicOperatorId#value"}, {"union", "lastUpdate#value"}, {"masked", "economicOperatorId#value"}, {"maskedBoth", "economicOperatorId#value"},
		{"maskedMeta", "economicOperatorId#value"}, {"maskedShell", "economicOperatorId#value"},
		{"hiddenID", "digitalProductPassportId"}, {"hiddenIDBoth", "digitalProductPassportId"},
		{"hiddenIDMeta", "digitalProductPassportId"}, {"hiddenIDShell", "digitalProductPassportId"}, {"hiddenDate", "lastUpdate#value"},
	} {
		rules = append(rules, elementReadTestRule(pair.sub, route, "$sme."+pair.fragment))
	}
	for _, rule := range rules {
		direct := maps.Clone(rule)
		direct["OBJECTS"] = []map[string]string{{"ROUTE": "/v1/dpps/*"}}
		rules = append(rules, direct)
	}
	rules = append(rules, completeDPPIdentifierRules()...)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return string(raw)
}

func verifyDPPPeerGrant(t *testing.T, f, legacy *scopeFixture, dir, issuer, managerKey, ref, guard string, token func(string, string, time.Time) string) {
	t.Helper()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "passport"}})
	require.NoError(t, err)
	bin := processBinary(t, filePublisherService)
	file := privateFile(t, dir, "peer-trust.json", trust)
	peer := startPolicyService(t, bin, []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=joint", "ABAC_POLICY_FILE_IMPORT=never", "ABAC_MANAGEMENT_API_ENABLED=false", "BASYX_HISTORY_MODE=off", "REBAC_ENABLED=true", "OIDC_TRUSTLISTPATH=" + file,
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_MANAGER_DSN=" + policyProcessDSN(f, f.old), "RLS_PV_MANAGER_BINDING_KEY_FILE=" + privateFile(t, dir, "peer-manager.key", []byte(managerKey))})
	// The independently running repository changes the exact metadata Submodel in the shared scope.
	path := peer + "/submodels/" + common.EncodeString(lookupDPPID+"/submodels/DppMetadata") + "/$access"
	get := func(base string) int {
		return testenv.DoHTTP(t, http.MethodGet, base+"/v1/dppsByProductId/"+url.PathEscape(lookupProductID), nil, map[string]string{"Authorization": "Bearer " + token("shell", "passport", time.Now().Add(time.Hour))}).Status
	}
	owner := map[string]string{"Authorization": "Bearer " + token("owner", "passport", time.Now().Add(time.Hour))}
	entries := []map[string]string{{"relation": "owner", "issuer": issuer, "subjectType": "user", "subject": "owner"}}
	for _, admit := range []bool{true, false} {
		status := testenv.DoHTTP(t, http.MethodGet, path, nil, owner)
		require.Equal(t, 200, status.Status, string(status.Body))
		owner["If-Match"] = status.Header.Get("ETag")
		granted := entries
		want := 404
		if admit {
			granted = append(granted, map[string]string{"relation": "viewer", "issuer": issuer, "subjectType": "user", "subject": "shell"})
			want = 200
		}
		raw, err := json.Marshal(map[string]any{"grants": granted})
		require.NoError(t, err)
		change := testenv.DoHTTP(t, http.MethodPut, path+"/grants", raw, owner)
		require.Equal(t, 200, change.Status, string(change.Body))
		delete(owner, "If-Match")
		require.Equal(t, want, get(guard))
		direct := testenv.DoHTTP(t, http.MethodGet, guard+"/v1/dpps/"+url.PathEscape(lookupDPPID), nil, map[string]string{"Authorization": "Bearer " + token("shell", "passport", time.Now().Add(time.Hour))})
		require.Equal(t, want, direct.Status, string(direct.Body))
	}
	// A linked shell viewer inherits the live metadata reference, and removal takes effect immediately.
	for _, pair := range []struct {
		db   *sql.DB
		base string
	}{{legacy.db, ref}, {f.service(t, f.alpha, "joint"), guard}} {
		var shell, sub string
		require.NoError(t, readRow(t, pair.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(lookupDPPID)), &shell))
		require.NoError(t, readRow(t, pair.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(lookupDPPID+"/submodels/DppMetadata")), &sub))
		q, args, err := dialect.Insert("rebac_submodel_link").Rows(goqu.Record{"submodel_uuid": sub, "aas_uuid": shell, "approved_by": "owner"}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = pair.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
		require.Equal(t, 200, get(pair.base))
		q, args, err = dialect.Delete("rebac_submodel_link").Where(goqu.C("submodel_uuid").Eq(sub), goqu.C("aas_uuid").Eq(shell)).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = pair.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
		require.Equal(t, 404, get(pair.base))
	}
}

func verifyDPPProductBinding(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	db, err := sql.Open("pgx", policyProcessDSN(f, f.protected))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_versions").Select("version_id").Where(goqu.Ex{"service_scope": "joint", "status": "active"}), &revision))

	for _, tc := range []struct {
		scope, method, path, rep string
		expected                 string
	}{
		{"joint", "POST", "/v1/dppsByProductIds", "full", "ENFORCEMENT-DPP-REQUEST"},
		{"beta", "GET", "/v1/dppsByProductId/live", "full", "ENFORCEMENT-DPP-REQUEST"},
		{"joint", "GET", "/v1/dppsByProductId/other", "full", "ENFORCEMENT-DPP-REQUEST"},
		{"joint", "GET", "/v1/dppsByProductId/live", "unrecognized", "ENFORCEMENT-DPP-REPRESENTATION"},
	} {
		tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		body, signature := signReadTestEnvelope(t, tx, key, map[string]any{"method": tc.method, "path": tc.path, "scope": tc.scope, "identifier": "live", "dppRevision": revision, "dppRepresentation": tc.rep, "subjectKeys": []string{}, "claims": map[string]string{"sub": "viewer", "iss": issuer}})
		q, args, err := dialect.From(goqu.Func("basyx_enforcement.dpp_by_product_id", body, signature)).Select("matches").Prepared(true).ToSQL()
		require.NoError(t, err)
		require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, args...).Scan(new(int)), tc.expected)
		require.NoError(t, tx.Rollback())
	}
	for _, role := range []string{f.reader, f.old} {
		var execute bool
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement.dpp_by_product_id(text,text)", "EXECUTE")), &execute))
		require.False(t, execute)
	}
	for _, role := range []string{f.protected, f.reader, f.old} {
		for _, fn := range []string{"dpp_flat_header(bigint,jsonb,bigint)", "dpp_scalar_roots(bigint,bigint)", "dpp_specification_header(bigint,jsonb)", "dpp_identifier_elements(bigint)", "dpp_bind_read(text,text,text)", "dpp_resolved_header(bigint,text,name,text[],jsonb,text,boolean,boolean)", "dpp_composite_validator(text,text)"} {
			var execute bool
			require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_function_privilege", role,
				"basyx_enforcement."+fn, "EXECUTE")), &execute))
			require.False(t, execute, "raw projection requires the fixed signed operation")
		}
	}
}

func verifyDPPStoredReferences(t *testing.T, legacy, guarded *scopeFixture, ref, guard, token string) {
	t.Helper()
	for _, test := range []struct {
		which, product  string
		legacy, guarded int
	}{{"shell", "alternate-owner", 200, 200}, {"semantic", lookupProductID, 404, 503}} {
		for _, fixture := range []*scopeFixture{legacy, guarded} {
			var query *goqu.UpdateDataset
			if test.which == "shell" {
				metadataRef := dialect.From("aas_submodel_reference").Join(goqu.T("aas"), goqu.On(goqu.I("aas.id").Eq(goqu.I("aas_submodel_reference.aas_id")))).
					Select(goqu.I("aas_submodel_reference.id")).Where(goqu.I("aas.aas_id").Eq("urn:pilot:external-shell"))
				query = dialect.Update("aas_submodel_reference_payload").Set(goqu.Record{"parent_reference_payload": goqu.Cast(goqu.V(`{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:missing-from-payload"}]}`), "jsonb")}).Where(goqu.C("reference_id").In(metadataRef))
			} else {
				metadata := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(lookupDPPID + "/submodels/DppMetadata"))
				query = dialect.Update("submodel_semantic_id_reference_payload").Set(goqu.Record{"parent_reference_payload": goqu.Cast(goqu.V(`{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:other-semantic"}]}`), "jsonb")}).Where(goqu.C("reference_id").In(metadata))
			}
			q, args, err := query.Prepared(true).ToSQL()
			require.NoError(t, err)
			modified, err := fixture.db.ExecContext(t.Context(), q, args...)
			require.NoError(t, err)
			n, err := modified.RowsAffected()
			require.NoError(t, err)
			require.EqualValues(t, 1, n)
		}
		path := "/v1/dppsByProductId/" + url.PathEscape(test.product)
		headers := map[string]string{"Authorization": "Bearer " + token}
		reference := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
		require.Equal(t, test.legacy, reference.Status, string(reference.Body))
		response := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
		require.Equal(t, test.guarded, response.Status, string(response.Body))
		if test.guarded == 200 {
			require.JSONEq(t, string(reference.Body), string(response.Body))
		} else {
			require.NotContains(t, string(response.Body), "operator-123")
		}
	}
}

func seedCustomDPPHeader(t *testing.T, f *scopeFixture) {
	t.Helper()
	bin := processBinary(t, filePublisherService)
	repo := startPolicyService(t, bin, []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String()})
	target := func(product string) string {
		return repo + "/submodels/" + common.EncodeString("urn:pilot:"+product+"/submodels/DppMetadata") + "/submodel-elements"
	}
	put := func(path string, property map[string]any) {
		t.Helper()
		data, err := json.Marshal(property)
		require.NoError(t, err)
		got := testenv.DoHTTP(t, http.MethodPost, path, data, nil)
		require.Equal(t, 201, got.Status, string(got.Body))
	}
	path := target("custom")
	for _, pair := range []struct{ name, value string }{{"ExtraReading", "opaque"}, {"value", "payload"}, {"contentType", "text/plain"}, {"url", "original"}, {"elements", "original-header-elements"}, {"Unpopulated", ""}} {
		property := map[string]any{"idShort": pair.name, "modelType": "Property", "valueType": "xs:string"}
		if pair.name != "Unpopulated" {
			property["value"] = pair.value
		}
		put(path, property)
	}
	put(target("reserved"), map[string]any{"idShort": "contentSpecificationIds", "modelType": "Property", "valueType": "xs:string", "value": "urn:unsupported"})
	put(target("numeric"), map[string]any{"idShort": "Reading", "modelType": "Property", "valueType": "xs:integer", "value": "9"})
}

func verifyCustomDPPHeader(t *testing.T, ref, guard string, token func(string, string, time.Time) string) {
	t.Helper()
	for _, tc := range []struct {
		subject, representation      string
		hasCustom, hasValue, hasType bool
		hasURL                       bool
	}{
		{"viewer", "compressed", true, true, true, true}, {"viewer", "full", true, true, true, true},
		{"customMask", "compressed", false, true, true, true}, {"hideType", "compressed", true, true, false, true},
		{"hideValue", "full", true, false, true, true}, {"hideURL", "full", true, true, true, false},
	} {
		t.Run("custom/"+tc.subject+"/"+tc.representation, func(t *testing.T) {
			headers := map[string]string{"Authorization": "Bearer " + token(tc.subject, "passport", time.Now().Add(time.Hour))}
			path := "/v1/dppsByProductId/custom?representation=" + tc.representation
			expected := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
			actual := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
			require.Equal(t, 200, expected.Status, string(expected.Body))
			require.Equal(t, 200, actual.Status, string(actual.Body))
			require.JSONEq(t, string(expected.Body), string(actual.Body))
			var value map[string]any
			require.NoError(t, json.Unmarshal(actual.Body, &value))
			_, hasCustom := value["ExtraReading"]
			_, hasValue := value["value"]
			_, hasType := value["contentType"]
			require.Equal(t, tc.hasCustom, hasCustom)
			require.Equal(t, tc.hasValue, hasValue)
			require.Equal(t, tc.hasType, hasType)
			url, hasURL := value["url"]
			require.Equal(t, tc.hasURL, hasURL)
			if hasURL {
				require.Equal(t, "original", url)
			}
			require.NotContains(t, value, "Unpopulated")
			if tc.representation == "full" {
				require.Equal(t, []any{}, value["elements"])
			} else {
				require.Equal(t, "original-header-elements", value["elements"])
			}
		})
	}
	headers := map[string]string{"Authorization": "Bearer " + token("viewer", "passport", time.Now().Add(time.Hour))}
	for _, test := range []struct {
		id     string
		legacy int
	}{{"numeric", 200}, {"reserved", 500}} {
		path := "/v1/dppsByProductId/" + test.id
		a := testenv.DoHTTP(t, http.MethodGet, ref+path, nil, headers)
		require.Equal(t, test.legacy, a.Status, string(a.Body))
		b := testenv.DoHTTP(t, http.MethodGet, guard+path, nil, headers)
		require.Equal(t, 503, b.Status, string(b.Body))
		require.NotContains(t, string(b.Body), "operator-123")
	}
}
