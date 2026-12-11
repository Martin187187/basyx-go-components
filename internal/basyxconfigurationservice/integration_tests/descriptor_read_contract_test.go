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
	"os"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func TestShippedSubmodelDescriptorPolicyMatchesStoredOwner(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "descriptor_read_data"))
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	for _, source := range []string{"../../../cmd/submodelregistryservice/config/access_rules/access-rules.json", "../../smregistry/security_tests/security_env/access-rules.json"} {
		raw, err := os.ReadFile(source) // #nosec G304 G703 -- repository policy fixtures.
		require.NoError(t, err)
		v, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "shipped-submodel-descriptor-policy")
		require.NoError(t, err)
		verifyDescriptorPolicyRows(t, f, v.VersionID)
	}
}

func verifyDescriptorPolicyRows(t *testing.T, f *scopeFixture, version int64) {
	t.Helper()
	var count int
	require.NoError(t, readRow(t, f.db, dialect.From("basyx_enforcement.compiled_rule").Select(goqu.COUNT("*")).Where(goqu.C("version_id").Eq(version)), &count))
	require.Positive(t, count)
	for _, tc := range []struct {
		role, name string
		clearance  int
		want       bool
	}{
		{"", "public", 0, true}, {"", "private", 0, false},
		{"viewer", "customer", 0, true}, {"viewer", "manufacturer", 0, false},
		{"viewer", "manufacturer", 1, true}, {"viewer", "private", 1, false},
		{"admin", "private", 10, true},
	} {
		t.Run(tc.role+"/"+tc.name, func(t *testing.T) {
			id := "urn:descriptor:" + tc.name
			var owner int64
			require.NoError(t, readRow(t, f.db, dialect.From("submodel_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(id), goqu.C("aas_descriptor_id").IsNull()), &owner))
			claims := map[string]any{"role": tc.role, "clear": tc.clearance}
			req, err := json.Marshal(map[string]any{"scope": "alpha", "claims": claims, "method": "GET", "path": "/submodel-descriptors/" + common.EncodeString(id)})
			require.NoError(t, err)
			fields, err := json.Marshal(map[string]any{"submodel_descriptor_id": owner, "$smdesc#id": id, "$smdesc#idShort": "Fixture"})
			require.NoError(t, err)
			allowed := dialect.From(goqu.Func("basyx_enforcement.matching_rule_filters", string(req), version, string(fields), "READ")).Select(goqu.L("1"))
			var actual bool
			require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Exists(allowed)), &actual))
			require.Equal(t, tc.want, actual)
		})
	}
}

const descriptorContractID = "urn:descriptor:customer"

const descriptorQueryRoute = "/query/submodel-descriptors"

func descriptorContractRules() []map[string]any {
	path := "/submodel-descriptors/" + common.EncodeString(descriptorContractID)
	conditional := elementReadTestRule("descriptorCustomer", path)
	conditional["FORMULA"] = map[string]any{"$and": []any{conditional["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": "$smdesc#endpoints[].protocolinformation.href"}, {"$strVal": "https://endpoint.example/customer"}}}}}
	fieldAlternative := elementReadTestRule("descriptorFieldAlternative", path)
	fieldAlternative["FORMULA"] = map[string]any{"$and": []any{fieldAlternative["FORMULA"],
		queryFieldEquals("$smdesc#endpoints[].protocolinformation.href", "https://endpoint.example/customer")}}
	query := elementReadTestRule("descriptorCustomer", descriptorQueryRoute)
	query["FORMULA"] = conditional["FORMULA"]
	union := elementReadTestRule("descriptorQueryUnion", descriptorQueryRoute)
	union["FORMULA"] = map[string]any{"$and": []any{union["FORMULA"], queryFieldEquals("$smdesc#id", "urn:descriptor:public")}}
	return []map[string]any{elementReadTestRule("descriptorReader", descriptorQueryRoute), query,
		elementReadTestRule("descriptorQueryMask", descriptorQueryRoute, "$smdesc#idShort", "$smdesc#endpoints[]"),
		elementReadTestRule("descriptorViewer", descriptorQueryRoute, "$smdesc#idShort"),
		elementReadTestRule("descriptorQuerySemantic", descriptorQueryRoute, "$smdesc#semanticId"),
		elementReadTestRule("descriptorQueryChild", descriptorQueryRoute, "$smdesc#endpoints[]"),
		elementReadTestRule("descriptorQueryOverlap", descriptorQueryRoute, "$smdesc#idShort"),
		elementReadTestRule("descriptorQueryOverlap", descriptorQueryRoute, "$smdesc#semanticId"),
		elementReadTestRule("descriptorQueryUnion", descriptorQueryRoute, "$smdesc#idShort"), union, elementReadTestRule("descriptorReader", "/submodel-descriptors/*"), conditional,
		elementReadTestRule("descriptorShortMask", path, "$smdesc#idShort"),
		elementReadTestRule("descriptorSemanticMask", path, "$smdesc#semanticId"),
		elementReadTestRule("descriptorFieldAlternative", path, "$smdesc#idShort"), fieldAlternative,
		elementReadTestRule("descriptorSiblingAlternatives", path, "$smdesc#idShort"),
		elementReadTestRule("descriptorSiblingAlternatives", path, "$smdesc#semanticId"),
		elementReadTestRule("descriptorChildMask", path, "$smdesc#endpoints[]", "$smdesc#supplementalSemanticIds[]")}
}

func verifyDescriptorServices(t *testing.T, f *scopeFixture, issuer string, clients ...environmentReadClient) {
	t.Helper()
	legacyCtx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: false}})
	expected, err := descriptors.GetSubmodelDescriptorByID(legacyCtx, f.db, descriptorContractID)
	require.NoError(t, err)
	require.Len(t, expected.Endpoints, 3)
	require.Equal(t, "https://endpoint.example/middle", expected.Endpoints[1].ProtocolInformation.Href)
	require.Equal(t, "https://endpoint.example/last", expected.Endpoints[2].ProtocolInformation.Href)
	ordinary, err := expected.ToJsonable()
	require.NoError(t, err)
	full, err := json.Marshal(ordinary)
	require.NoError(t, err)
	require.Contains(t, string(full), "urn:nested")
	require.Contains(t, string(full), "SUPPLEMENT")
	require.Contains(t, string(full), "FixtureExtension")
	require.Contains(t, string(full), "urn:value")
	delete(ordinary, "endpoints")
	delete(ordinary, "supplementalSemanticIds")
	delete(ordinary, "supplementalSemanticId")
	masked, err := json.Marshal(ordinary)
	require.NoError(t, err)
	point := "/submodel-descriptors/" + common.EncodeString(descriptorContractID)
	for _, client := range clients {
		for actor, want := range map[string][]byte{
			"descriptorReader": full, "descriptorCustomer": full, "descriptorFieldAlternative": full,
			"descriptorSiblingAlternatives": full, "descriptorChildMask": masked,
		} {
			got := client.request(t, actor, http.MethodGet, point, nil, "")
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
			require.JSONEq(t, string(want), string(got.Body))
			tag := got.Header.Get("ETag")
			require.NotEmpty(t, tag)
			same := client.request(t, actor, http.MethodGet, point, nil, tag)
			require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
			require.Empty(t, same.Body)
		}
		missing := client.request(t, "descriptorReader", http.MethodGet, "/submodel-descriptors/"+common.EncodeString("urn:descriptor:missing"), nil, "")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
		for _, actor := range []string{"descriptorShortMask", "descriptorSemanticMask"} {
			hidden := client.request(t, actor, http.MethodGet, point, nil, "")
			require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
			require.Empty(t, hidden.Header.Get("ETag"))
			require.Equal(t, descriptorReadErrorMessages(t, missing.Body), descriptorReadErrorMessages(t, hidden.Body))
		}
	}
	for _, client := range clients {
		verifyDescriptorIdentifierPages(t, client)
	}
	verifyDescriptorRelationships(t, f, issuer, point, full, clients)
}

func descriptorReadErrorMessages(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var response struct {
		Messages []map[string]any `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	require.NotEmpty(t, response.Messages)
	for _, message := range response.Messages {
		delete(message, "timestamp")
	}
	return response.Messages
}

func verifyDescriptorIdentifierPages(t *testing.T, client environmentReadClient) {
	t.Helper()
	ids := []string{descriptorContractID, "urn:descriptor:manufacturer", "urn:descriptor:private", "urn:descriptor:public"}
	for _, tc := range []struct {
		actor, shortName, cursor, next string
		requested, want                []string
	}{
		{"descriptorReader", "", "", ids[2], ids, ids[:2]},
		{"descriptorReader", "", ids[2], "", ids, ids[2:]},
		{"descriptorReader", "Fixture", ids[1], "", ids[2:], ids[2:]},
		{"descriptorReader", "EmbeddedTwin", "", "", ids, []string{}},
		{"descriptorReader", "", "", "", []string{ids[1], ids[1]}, ids[1:2]},
		{"descriptorCustomer", "", "", "", ids, ids[:1]},
		{"descriptorCustomer", "", ids[1], "", ids, []string{}},
		{"descriptorCustomer", "", "urn:descriptor:absent", "", ids, []string{}},
		{"descriptorQueryMask", "", "", "", ids, []string{}},
		{"descriptorQueryMask", "Fixture", "", "", ids, []string{}},
		{"descriptorQuerySemantic", "", "", "", ids, []string{}},
		{"descriptorQueryChild", "", "", ids[2], ids, ids[:2]},
		{"descriptorQueryOverlap", "", "", ids[2], ids, ids[:2]},
		{"descriptorQueryUnion", "", "", "", ids, ids[3:]},
		{"descriptorQueryUnion", "Fixture", ids[0], "", ids, []string{}},
		{"descriptorQueryUnion", "Fixture", ids[3], "", ids, ids[3:]},
	} {
		path := descriptorQueryRoute + "?limit=2"
		if tc.cursor != "" {
			path += "&cursor=" + common.EncodeString(tc.cursor)
		}
		body := resourceQueryBody(t, "$smdesc", tc.requested, tc.shortName)
		response := client.request(t, tc.actor, http.MethodPost, path, []byte(body), "")
		assertIdentifierResponse(t, response.Status, response.Body, tc.want, tc.next)
	}
	body := []byte(`{"$select":"id","$condition":{"$eq":[{"$field":"$smdesc#idShort"},{"$strVal":"Fixture"}]}}`)
	unsupported := client.request(t, "descriptorReader", http.MethodPost, descriptorQueryRoute, body, "")
	require.Equal(t, http.StatusServiceUnavailable, unsupported.Status, string(unsupported.Body))
}

func verifyDescriptorRelationships(t *testing.T, f *scopeFixture, issuer, point string, full []byte, clients []environmentReadClient) {
	t.Helper()
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	descriptorID := func(embedded bool) string {
		var uid string
		q := dialect.From("public.descriptor").Join(goqu.T("submodel_descriptor"), goqu.On(goqu.I("descriptor.id").Eq(goqu.I("submodel_descriptor.descriptor_id")))).Where(goqu.I("submodel_descriptor.id").Eq(descriptorContractID))
		if embedded {
			q = q.Where(goqu.C("aas_descriptor_id").IsNotNull())
		} else {
			q = q.Where(goqu.C("aas_descriptor_id").IsNull())
		}
		require.NoError(t, readRow(t, f.db, q.Select(goqu.I("descriptor.auth_uuid")), &uid))
		return uid
	}
	share := func(db *sql.DB, resource string) rebac.Grant {
		g := grant(resource)
		g.SubjectIssuer, g.SubjectName, g.Relation = issuer, "descriptorViewer", "viewer"
		g.SubjectKey = rebac.UserKey(issuer, g.SubjectName)
		require.True(t, insertGrant(t, db, g))
		return g
	}
	verify := func(allowed bool) {
		t.Helper()
		for _, client := range clients {
			wantIDs := []string{}
			if allowed {
				wantIDs = []string{descriptorContractID}
			}
			query := resourceQueryBody(t, "$smdesc", []string{descriptorContractID}, "")
			page := client.request(t, "descriptorViewer", http.MethodPost, descriptorQueryRoute, []byte(query), "")
			assertIdentifierResponse(t, page.Status, page.Body, wantIDs, "")
			res := client.request(t, "descriptorViewer", http.MethodGet, point, nil, "")
			if allowed {
				require.Equal(t, http.StatusOK, res.Status, string(res.Body))
				require.JSONEq(t, string(full), string(res.Body))
			} else {
				require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
			}
		}
	}
	uid := descriptorID(false)
	resource := rebac.ResourceKey("submodel_descriptor", uid)
	share(beta, resource)
	share(alpha, rebac.ResourceKey("submodel_descriptor", descriptorID(true)))
	verify(false)
	direct := share(alpha, resource)
	verify(true)
	removeTestGrant(t, alpha, direct)
	verify(false)
	var sourceID string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier)), &sourceID))
	source := share(alpha, rebac.ResourceKey("submodel", sourceID))
	record := dialect.Insert("rebac_derivation").Rows(goqu.Record{"object_uuid": uid, "object_type": "submodel_descriptor", "source_uuid": source.ObjectUUID, "source_type": "submodel"})
	query, args, err := record.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = beta.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	verify(false)
	_, err = alpha.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	verify(true)
	removeTestGrant(t, alpha, source)
	verify(false)
}

func removeTestGrant(t *testing.T, db *sql.DB, g rebac.Grant) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, g))
	require.NoError(t, tx.Commit())
}
