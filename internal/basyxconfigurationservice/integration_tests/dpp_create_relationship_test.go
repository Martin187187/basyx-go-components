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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/stretchr/testify/require"
)

func giveDPPCreator(t *testing.T, db *sql.DB, issuer, actor, kind string) {
	t.Helper()
	g := grant("repository:" + kind)
	g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = actor, issuer, rebac.UserKey(issuer, actor), rebac.RelationCreator
	require.True(t, insertGrant(t, db, g))
}

func verifyCreatedDPPAccess(t *testing.T, db *sql.DB, issuer, actor, id string, memberCount int) {
	t.Helper()
	actorKey := rebac.UserKey(issuer, actor)
	var links, owners, shellRevision, memberRevisions int
	shell := dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id))
	members := dialect.From("submodel").Select("auth_uuid").Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), id+"/submodels/"))
	require.NoError(t, readRow(t, db, dialect.From("rebac_submodel_link").Select(goqu.COUNT("*")).Where(goqu.C("aas_uuid").In(shell), goqu.C("submodel_uuid").In(members), goqu.C("approved_by").Eq(actorKey)), &links))
	require.Equal(t, memberCount, links)
	grants := dialect.From(goqu.T("rebac_grant").As("g")).Where(goqu.Ex{"g.relation": "owner", "g.subject_key": actorKey, "g.subject_issuer": issuer, "g.subject_name": actor, "g.created_by": actorKey})
	require.NoError(t, readRow(t, db, grants.Select(goqu.COUNT("*")).Where(goqu.Or(goqu.I("g.object_uuid").In(shell), goqu.I("g.object_uuid").In(members))), &owners))
	require.Equal(t, memberCount+1, owners)
	revisions := grants.Join(goqu.T("rebac_object_revision").As("r"), goqu.On(goqu.I("r.object_key").Eq(goqu.I("g.object_key"))))
	require.NoError(t, readRow(t, db, revisions.Select(goqu.I("r.revision")).Where(goqu.I("g.object_uuid").In(shell)), &shellRevision))
	require.Equal(t, 1, shellRevision)
	require.NoError(t, readRow(t, db, revisions.Select(goqu.COUNT("*")).Where(goqu.I("g.object_uuid").In(members), goqu.I("r.revision").Eq(2)), &memberRevisions))
	require.Equal(t, memberCount, memberRevisions)
	for _, table := range []struct {
		name, fk, family, column string
		ids                      *goqu.SelectDataset
	}{
		{"aas_payload", "aas_id", "aas", "aas_id", dialect.Select(goqu.V(id))},
		{"submodel_payload", "submodel_id", "submodel", "submodel_identifier", dialect.From("submodel").Select("submodel_identifier").Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), id+"/submodels/"))},
	} {
		var attributed int
		q := dialect.From(goqu.T(table.name).As("p")).Join(goqu.T(table.family).As("t"), goqu.On(goqu.I("t.id").Eq(goqu.I("p."+table.fk)))).Where(goqu.I("t."+table.column).In(table.ids), goqu.L("? #>> '{creator,keys,0,value}' = ?", goqu.I("p.administrative_information_payload"), issuer+"|"+actor)).Select(goqu.COUNT("*"))
		require.NoError(t, readRow(t, db, q, &attributed))
		if table.family == "aas" {
			require.Equal(t, 1, attributed)
		} else {
			require.Equal(t, memberCount, attributed)
		}
	}
}

func TestScopedCompressedPassportCreators(t *testing.T) {
	// This test uses the physical standby shared by all fixture databases.
	f, reference := newFixture(t), newFixture(t)
	for _, database := range []*scopeFixture{f, reference} {
		t.Run("seed_unshared_element", func(t *testing.T) {
			seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + database.url.String()})
			for _, id := range []string{deletePassportID, deletePassportID + "-repo", deletePassportID + "-group", deletePassportID + "-link"} {
				seedDPPWithHeader(t, seed, id, id+":product", map[string]any{
					"facilityId": "origin", "contentSpecificationIds": []string{compoundSection},
					compoundSection: map[string]string{"Pressure": "initial", "Retained": "unchanged"},
				})
			}
			var member string
			query := dialect.From("submodel").Select("submodel_identifier").Where(goqu.C("id_short").Neq("DppMetadata"),
				goqu.Func("starts_with", goqu.C("submodel_identifier"), deletePassportID+"/submodels/"))
			require.NoError(t, readRow(t, database.db, query, &member))
			seedShellWithMember(t, database, retainedShellID, member)
			seedDPPWithHeader(t, seed, elementDPPID, "product-element", map[string]any{"facilityId": "origin", "contentSpecificationIds": []string{compoundSection}, compoundSection: map[string]string{"Pressure": "initial", "Retained": "unchanged"}})
		})
	}

	dir := t.TempDir()
	file := privateFile(t, dir, "rules.json", []byte(facilityPolicy(t)))
	grouped := strings.Repeat("production-team-", 13)
	issuer, sign := testTokenIssuer(t)
	token := func(actor, audience string, expiry time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": actor, "exp": expiry.Unix()}
		if actor == grouped {
			claims["groups"] = []string{"passport-producers"}
		}
		return sign(claims)
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	key, err := hex.DecodeString(keys[f.protected])
	require.NoError(t, err)
	scopes := f.split()
	scopes[0].Name = "joint"
	scopes[0].Readers = nil
	scopes[0].Controllers = []string{f.reader}
	scopes[0].DPPReaders = []string{f.protected}
	scopes[0].DPPWriters = []string{f.old}
	scopes[0].StartupPublisher = f.alpha
	scopes[0].DPPPolicyFile = file
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha"}}))
	scoped := f.service(t, f.alpha, "joint")
	seedDPPCreators(t, issuer, f.service(t, f.beta, "beta"), reference.db, scoped)
	env := dppProcessEnvironment(t, dir, file, issuer, true)
	refURL := startPolicyService(t, processBinary(t, "dppapiservice"), slices.Concat(env, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + reference.url.String()}))
	peerURL := startRestrictedDPPAt(t, f, t.TempDir(), env, key, policyProcessDSN(f, f.protected))
	env = slices.Concat(env, []string{"RLS_PV_DPP_WRITER_DSN=" + policyProcessDSN(f, f.old), "RLS_PV_DPP_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.old]))})
	guardURL := startRestrictedDPPAt(t, f, dir, env, key, policyProcessDSN(f, f.protected))
	ref, guard := sequenceEndpoint{reference, refURL}, sequenceEndpoint{f, guardURL}
	t.Run("replica_rechecks_element_mask", func(t *testing.T) { verifyDPPElementStandby(t, f, scoped, file, issuer, key, token) })
	t.Run("scoped_element_updates", func(t *testing.T) {
		verifyDPPElementRelationships(t, ref, guard, scoped, f.service(t, f.beta, "beta"), issuer, grouped, token)
	})

	t.Run("delete_retains_content_and_scoped_audit", func(t *testing.T) {
		verifyPassportDeletion(t, ref, guard, scoped, f.service(t, f.beta, "beta"), issuer, token)
		verifyPassportDeleteGrants(t, ref, guard, scoped, issuer, grouped, token)
		verifyPassportDeleteRevocation(t, guard, scoped, issuer, token)
	})

	for _, tc := range []struct {
		actor  string
		status int
	}{{"otherScope", 403}, {"aasOnly", 403}, {"submodelOnly", 403}, {"creator", 201}, {"both", 201}, {"bothAdmin", 201}, {grouped, 201}} {
		t.Run(tc.actor, func(t *testing.T) {
			id := "urn:pilot:relationship:" + tc.actor
			compareCreateRequests(t, ref, guard, token, tc.actor, createDPPDocument(t, id), nil, tc.status)
			if tc.status != http.StatusCreated {
				for _, db := range []*sql.DB{reference.db, scoped} {
					requireNoCreatedPassport(t, db, id)
				}
				return
			}
			compareCreatorPassportReads(t, token, tc.actor, id, refURL, guardURL, peerURL)
			for _, db := range []*sql.DB{reference.db, scoped} {
				verifyCreatedDPPAccess(t, db, issuer, tc.actor, id, 2)
			}
		})
	}
	fresh := createDPPDocument(t, "urn:pilot:relationship:conditional")
	compareCreateRequests(t, ref, guard, token, "aasOnly", fresh, map[string]string{"If-Match": `"stale"`}, 412)
	compareCreateRequests(t, ref, guard, token, "otherScope", fresh, map[string]string{"If-Match": `"stale"`}, 403)
	compareCreateRequests(t, ref, guard, token, "submodelOnly", []byte(`{"dppStatus":"incomplete"}`), nil, 400)
	compareCreateRequests(t, ref, guard, token, "otherScope", []byte(`{"dppStatus":"incomplete"}`), nil, 403)
	duplicate := createDPPDocument(t, "urn:pilot:relationship:creator")
	for _, tc := range []struct {
		actor  string
		status int
	}{{"both", 409}, {"aasOnly", 409}, {"submodelOnly", 403}, {"otherScope", 403}} {
		compareCreateRequests(t, ref, guard, token, tc.actor, duplicate, nil, tc.status)
	}
	t.Run("metadata_only_create", func(t *testing.T) {
		verifyMetadataOnlyCreates(t, ref, guard, token, "both")
	})
	t.Run("inherited_member_visibility", func(t *testing.T) {
		compareDPPInheritedReads(t, issuer, token, []*sql.DB{reference.db, scoped}, refURL, guardURL, peerURL)
	})
	t.Run("configured_subject_claim", func(t *testing.T) {
		const actor = "scoped-operator"
		custom := slices.Concat(env, []string{"REBAC_SUBJECT_CLAIM=employeeID"})
		baseline := startPolicyService(t, processBinary(t, "dppapiservice"), slices.Concat(custom, []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + reference.url.String()}))
		protected := startRestrictedDPPAt(t, f, t.TempDir(), custom, key, policyProcessDSN(f, f.protected))
		mapped := func(sub, audience string, expiry time.Time) string {
			return sign(map[string]any{"iss": issuer, "aud": audience, "sub": sub, "employeeID": actor, "exp": expiry.Unix()})
		}
		id := "urn:pilot:relationship:configured-claim"
		compareCreateRequests(t, sequenceEndpoint{reference, baseline}, sequenceEndpoint{f, protected}, mapped, "creator", createDPPDocument(t, id), nil, 201)
		for _, db := range []*sql.DB{reference.db, scoped} {
			verifyCreatedDPPAccess(t, db, issuer, actor, id, 2)
		}
	})
	t.Run("typed_single_section_create", func(t *testing.T) {
		verifyTypedDPPCreateScoped(t, ref, guard, scoped, issuer, token, typedDPPCreateBody, "DppMetadata", "TechnicalData")
	})
	t.Run("typed_two_section_create", func(t *testing.T) {
		verifyTypedDPPCreateScoped(t, ref, guard, scoped, issuer, token, twoSectionDPPCreateBody, "DppMetadata", "TechnicalData", "UsageData")
	})
	t.Run("rollback_owner_and_inheritance_on_member_collision", func(t *testing.T) {
		before := compoundRelationships(t, f)
		verifyMemberCollisionRollback(t, ref, guard, token)
		require.Equal(t, before, compoundRelationships(t, f))
	})
	t.Run("committed_revocation_during_create", func(t *testing.T) { verifyDPPCreatorRevocation(t, f, scoped, guardURL, issuer, token) })
	denied := testenv.DoHTTP(t, http.MethodPatch, guardURL+"/v1/dpps/urn:pilot:relationship:both", []byte(`{"facilityId":"disabled"}`), dppHeaders(token, "restricted"))
	require.Equal(t, http.StatusServiceUnavailable, denied.Status)
	t.Run("external_member_witness", func(t *testing.T) {
		verifyExternalElementWitness(t, ref, guard, scoped, issuer, token)
	})
}

func verifyTypedDPPCreateScoped(t *testing.T, ref, guard sequenceEndpoint, scoped *sql.DB, issuer string, token dppToken, makeBody func(*testing.T, string) []byte, members ...string) {
	t.Helper()
	prefix := fmt.Sprintf("urn:pilot:relationship:typed-create:%d:", len(members))
	for _, actor := range []string{"aasOnly", "submodelOnly", "otherScope"} {
		id := prefix + actor
		compareCreateRequests(t, ref, guard, token, actor, makeBody(t, id), nil, http.StatusForbidden)
		for _, db := range []*sql.DB{ref.f.db, scoped} {
			requireNoCreatedPassport(t, db, id)
		}
	}
	id := prefix + "both"
	body := makeBody(t, id)
	compareCreateRequests(t, ref, guard, token, "both", body, nil, http.StatusCreated)
	compareCreateRequests(t, ref, guard, token, "both", body, nil, http.StatusConflict)
	compareTypedDPPCreateReads(t, ref.url, guard.url, id, token)
	for _, db := range []*sql.DB{ref.f.db, scoped} {
		verifyCreatedDPPAccess(t, db, issuer, "both", id, len(members))
	}
	for _, name := range members {
		member := id + "/submodels/" + name
		require.Equal(t, createdTypedDPPMember(t, ref.f.db, member), createdTypedDPPMember(t, guard.f.db, member))
	}
	for _, endpoint := range []sequenceEndpoint{ref, guard} {
		verifyTypedDPPDeletion(t, endpoint, id, token, members[1:])
	}
}

func verifyTypedDPPDeletion(t *testing.T, endpoint sequenceEndpoint, id string, token dppToken, retained []string) {
	t.Helper()
	address := endpoint.url + "/v1/dpps/" + id
	headers := dppHeaders(token, "both")
	before := testenv.DoHTTP(t, http.MethodGet, address, nil, headers)
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	require.NotEmpty(t, before.Header.Get("ETag"))
	headers["If-Match"] = `"stale"`
	stale := testenv.DoHTTP(t, http.MethodDelete, address, nil, headers)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	unchanged := testenv.DoHTTP(t, http.MethodGet, address, nil, dppHeaders(token, "both"))
	require.Equal(t, before.Body, unchanged.Body)
	require.Equal(t, before.Header.Get("ETag"), unchanged.Header.Get("ETag"))
	headers["If-Match"] = before.Header.Get("ETag")
	deleted := testenv.DoHTTP(t, http.MethodDelete, address, nil, headers)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	require.Empty(t, deleted.Body)
	require.Empty(t, deleted.Header.Get("ETag"))
	var count int
	members := dialect.From("submodel").Select(goqu.COUNT("*")).Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), id+"/submodels/"))
	require.NoError(t, readRow(t, endpoint.f.db, members, &count))
	require.Equal(t, len(retained), count)
	for _, member := range retained {
		require.NotEmpty(t, createdTypedDPPMember(t, endpoint.f.db, id+"/submodels/"+member))
	}
}

func typedDPPCreateBody(t *testing.T, id string) []byte {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(createDPPDocument(t, id), &document))
	delete(document, compoundSection)
	document["contentSpecificationIds"] = []string{"urn:spec:technical"}
	var stock map[string]any
	require.NoError(t, json.Unmarshal([]byte(exactStockProductPayload), &stock))
	technical := stock["urn:example:semantic:technical-data"].(map[string]any)
	technical["dimensions"] = map[string]any{"widthMm": 120, "heightMm": 80, "volume": 4180.75, "enabled": true}
	technical["documents"] = []map[string]any{{"label": "first", "limit": 12}, {"label": "second", "limit": 19}}
	document["technicalData"] = technical
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	return raw
}

func twoSectionDPPCreateBody(t *testing.T, id string) []byte {
	t.Helper()
	const technicalID, usageID = "urn:spec:technical", "urn:spec:usage"
	var document map[string]any
	require.NoError(t, json.Unmarshal(typedDPPCreateBody(t, id), &document))
	document["contentSpecificationIds"] = []string{usageID, technicalID}
	technical := document["technicalData"].(map[string]any)
	technical["objectType"] = "DataElementCollection"
	technical["dictionaryReference"] = technicalID
	document["usageData"] = map[string]any{
		"objectType": "DataElementCollection", "dictionaryReference": usageID,
		"counter": 120001, "instructions": map[string]any{"details": map[string]any{"active": false}},
	}
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	return raw
}

func compareTypedDPPCreateReads(t *testing.T, ref, guard, id string, token dppToken) {
	t.Helper()
	for _, representation := range []string{"compressed", "full"} {
		target := "/v1/dpps/" + id + "?representation=" + representation
		headers := dppHeaders(token, "both")
		want := testenv.DoHTTP(t, http.MethodGet, ref+target, nil, headers)
		got := testenv.DoHTTP(t, http.MethodGet, guard+target, nil, headers)
		assertCreateResponses(t, want, got, http.StatusOK)
		require.Equal(t, want.Body, got.Body)
		require.Contains(t, string(got.Body), "https://example.test/manual.pdf")
		require.Contains(t, string(got.Body), "Una Cosa")
		require.Contains(t, string(got.Body), "4180.75")
		require.NotEmpty(t, got.Header.Get("ETag"))
	}
}

func createdTypedDPPMember(t *testing.T, db *sql.DB, id string) map[string]any {
	t.Helper()
	backend, err := sm.NewSubmodelDatabaseFromPools(db, db, nil, "off")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	member, err := backend.GetSubmodelByID(ctx, id, "deep", false, true)
	require.NoError(t, err)
	graph, err := jsonization.ToJsonable(member)
	require.NoError(t, err)
	return graph
}

func compareDPPInheritedReads(t *testing.T, issuer string, token dppToken, principals []*sql.DB, refURL string, guards ...string) {
	t.Helper()
	const id = "urn:pilot:relationship:both"
	const actor = "shellViewer"
	for _, db := range principals {
		var authUUID string
		require.NoError(t, readRow(t, db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id)), &authUUID))
		for _, reader := range []string{actor, "restricted"} {
			g := grant("aas:" + authUUID)
			g.Relation, g.SubjectIssuer, g.SubjectName, g.SubjectKey = rebac.RelationViewer, issuer, reader, rebac.UserKey(issuer, reader)
			require.True(t, insertGrant(t, db, g))
		}
	}
	compareCreatorPassportReads(t, token, actor, id, refURL, guards...)
	compareCreatorPassportReads(t, token, "restricted", id, refURL, guards...)
	for _, member := range []string{"Alpha-300a3b7c4fe0b204", "DppMetadata"} {
		identifier := id + "/submodels/" + member
		for _, db := range principals {
			revokeCreatedMemberLink(t, db, identifier)
		}
		target := "/v1/dpps/" + id
		want := testenv.DoHTTP(t, http.MethodGet, refURL+target, nil, dppHeaders(token, actor))
		require.Equal(t, http.StatusNotFound, want.Status, string(want.Body))
		require.Contains(t, string(want.Body), identifier)
		for _, base := range guards {
			got := testenv.DoHTTP(t, http.MethodGet, base+target, nil, dppHeaders(token, actor))
			assertCreateResponses(t, want, got, http.StatusNotFound)
			require.Empty(t, got.Header.Get("ETag"))
		}
	}
	compareCreatorPassportReads(t, token, "both", id, refURL, guards...)
}

func revokeCreatedMemberLink(t *testing.T, db *sql.DB, identifier string) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	member := dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(identifier))
	links, err := rebac.DeleteSubmodelLinks(t.Context(), tx, goqu.C("submodel_uuid").In(member))
	require.NoError(t, err)
	require.Len(t, links, 1)
	require.NoError(t, tx.Commit())
}

func verifyDPPCreatorRevocation(t *testing.T, f *scopeFixture, scoped *sql.DB, guardURL, issuer string, token dppToken) {
	t.Helper()
	const id = "urn:pilot:relationship:revoked"
	g := grant("repository:submodel")
	g.Relation, g.SubjectKey = "creator", rebac.UserKey(issuer, "both")
	tx, err := scoped.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, g))
	result := make(chan testenv.HTTPResult, 1)
	headers := dppHeaders(token, "both")
	payload := createDPPDocument(t, id)
	go func() { result <- testenv.DoHTTP(t, http.MethodPost, guardURL+"/v1/dpps", payload, headers) }()
	waitForDPPDatabaseBlock(t, f, f.old, result)
	require.NoError(t, tx.Commit())
	got := <-result
	require.Equal(t, 403, got.Status, string(got.Body))
	require.Contains(t, string(got.Body), "SMREPO-NEWSM-ABACDENIED")
	requireNoCreatedPassport(t, f.db, id)
	giveDPPCreator(t, scoped, issuer, "both", "submodel")
	got = testenv.DoHTTP(t, http.MethodPost, guardURL+"/v1/dpps", payload, headers)
	require.Equal(t, 201, got.Status, string(got.Body))
	verifyCreatedDPPAccess(t, scoped, issuer, "both", id, 2)
}

func requireNoCreatedPassport(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	for table, column := range map[string]string{"aas": "aas_id", "submodel": "submodel_identifier", "resource_revision": "identifier"} {
		var count int
		require.NoError(t, readRow(t, db, dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.Func("starts_with", goqu.C(column), id)), &count))
		require.Zero(t, count)
	}
}

func compareCreatorPassportReads(t *testing.T, token dppToken, actor, id, reference string, readers ...string) {
	t.Helper()
	path := "/v1/dpps/" + id
	headers := dppHeaders(token, actor)
	want := testenv.DoHTTP(t, http.MethodGet, reference+path, nil, headers)
	require.Equal(t, http.StatusOK, want.Status, string(want.Body))
	for _, reader := range readers {
		got := testenv.DoHTTP(t, http.MethodGet, reader+path, nil, headers)
		require.Equal(t, want.Status, got.Status, string(got.Body))
		require.Equal(t, want.Body, got.Body)
		require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
		denied := testenv.DoHTTP(t, http.MethodGet, reader+path, nil, dppHeaders(token, "otherScope"))
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	}
}

func seedDPPCreators(t *testing.T, issuer string, other *sql.DB, principals ...*sql.DB) {
	t.Helper()
	for _, db := range principals {
		for _, kind := range []string{"aas", "submodel"} {
			giveDPPCreator(t, db, issuer, "both", kind)
			giveDPPCreator(t, db, issuer, kind+"Only", kind)
			admin := grant("repository:" + kind)
			admin.Relation, admin.SubjectName, admin.SubjectIssuer, admin.SubjectKey = rebac.RelationAdmin, "bothAdmin", issuer, rebac.UserKey(issuer, "bothAdmin")
			require.True(t, insertGrant(t, db, admin))
			group := grant("repository:" + kind)
			group.Relation, group.SubjectType, group.SubjectName, group.SubjectIssuer = "creator", "group", "passport-producers", issuer
			group.SubjectKey = rebac.GroupKey(issuer, group.SubjectName)
			require.True(t, insertGrant(t, db, group))
		}
	}
	for _, kind := range []string{"aas", "submodel"} {
		giveDPPCreator(t, other, issuer, "otherScope", kind)
	}
}
