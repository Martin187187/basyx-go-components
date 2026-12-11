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
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func discoveryFieldDeleteRules() []any {
	const route = "/lookup/shells/*"
	claim := func(actor string) map[string]any {
		r := elementReadTestRule(actor, route)
		r["ACL"] = map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{"DELETE"}, "ACCESS": "ALLOW"}
		return r
	}
	withField := func(actor string) map[string]any {
		r := claim(actor)
		r["FORMULA"] = map[string]any{"$and": []any{r["FORMULA"],
			queryFieldEquals("$bd#specificAssetIds[].externalSubjectId.keys[].value", "PUBLIC_READABLEs")}}
		return r
	}
	return []any{withField("field-delete"), withField("independent-delete"), claim("independent-delete")}
}

func checkDiscoveryFieldDeleteContract(t *testing.T, client environmentReadClient, prefix string) {
	t.Helper()
	id := prefix + "mismatch"
	before := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	denied := discoveryDeleteHTTP(t, client, "field-delete", id, "If-Match", "*")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	after := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	require.Equal(t, before.Body, after.Body)
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	for _, test := range []struct{ id, actor string }{{prefix + "match", "field-delete"}, {prefix + "independent", "independent-delete"}} {
		reply := discoveryDeleteHTTP(t, client, test.actor, test.id, "If-Match", "*")
		require.Equal(t, http.StatusNoContent, reply.Status, string(reply.Body))
		gone := client.request(t, "point-all", http.MethodGet, discoveryPointPath(test.id), nil, "")
		require.Equal(t, http.StatusNotFound, gone.Status, string(gone.Body))
	}
}

func checkScopedDiscoveryDeletion(t *testing.T, setup assetLookupServices) {
	t.Helper()
	f := setup.fixture
	id := shellDescriptorIDs[3]
	var target, source string
	require.NoError(t, readRow(t, f.db, dialect.From("aas_identifier").Select("auth_uuid").Where(goqu.C("aasid").Eq(id)), &target))
	require.NoError(t, readRow(t, f.db, dialect.From("descriptor").Join(goqu.T("aas_descriptor"), goqu.On(goqu.I("descriptor.id").Eq(goqu.I("aas_descriptor.descriptor_id")))).
		Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(id)), &source))
	env := slices.Concat(setup.env, setup.guarded, []string{"REBAC_ENABLED=true"})
	client := environmentReadClient{base: startPolicyService(t, processBinary(t, "discoveryservice"), env), issue: setup.issue}
	scopeA, scopeB := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	headA := insertDiscoveryDeleteScopeEvidence(t, f, scopeA, "alpha", target)
	headB := insertDiscoveryDeleteScopeEvidence(t, f, scopeB, "beta", target)
	scopeGrant := grant(rebac.ResourceKey(rebac.TypeAssetLinks, target))
	scopeGrant.SubjectIssuer, scopeGrant.SubjectName = setup.issuer, "field-delete"
	scopeGrant.SubjectKey = rebac.UserKey(setup.issuer, scopeGrant.SubjectName)
	require.True(t, insertGrant(t, scopeB, scopeGrant))
	rejected := discoveryDeleteHTTP(t, client, "field-delete", id, "If-Match", "*")
	require.Equal(t, http.StatusForbidden, rejected.Status, string(rejected.Body))
	scopeGrant.Relation = "editor"
	require.True(t, insertGrant(t, scopeA, scopeGrant))
	rejected = discoveryDeleteHTTP(t, client, "field-delete", id, "If-Match", "*")
	require.Equal(t, http.StatusForbidden, rejected.Status, string(rejected.Body))
	assertDiscoveryDeleteScopeState(t, scopeA, headA, target, 1)
	assertDiscoveryDeleteScopeState(t, scopeB, headB, target, 1)

	for _, db := range []*sql.DB{scopeA, scopeB} {
		insertDiscoveryDerivation(t, db, target, source)
		assertDiscoveryDerivationCount(t, db, target, 1)
	}
	scopeGrant.ObjectKey, scopeGrant.ObjectType, scopeGrant.ObjectUUID = rebac.ResourceKey(rebac.TypeAASDescriptor, source), rebac.TypeAASDescriptor, source
	scopeGrant.Relation = "owner"
	require.True(t, insertGrant(t, scopeA, scopeGrant))
	reply := discoveryDeleteHTTP(t, client, "field-delete", id, "If-Match", "*")
	require.Equal(t, http.StatusNoContent, reply.Status, string(reply.Body))
	assertDiscoveryDeleteScopeState(t, scopeA, headA, target, 0)
	assertDiscoveryDeleteScopeState(t, scopeB, headB, target, 0)
	var remains bool
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Exists(dialect.From("aas_descriptor").Where(goqu.C("id").Eq(id)))), &remains))
	require.True(t, remains)
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("aas_identifier").Rows(goqu.Record{"aasid": id}))
	var replacement string
	require.NoError(t, readRow(t, f.db, dialect.From("aas_identifier").Select("auth_uuid").Where(goqu.C("aasid").Eq(id)), &replacement))
	require.NotEqual(t, target, replacement)
	for _, db := range []*sql.DB{scopeA, scopeB} {
		grants, err := rebac.ListGrants(t.Context(), db, rebac.ResourceKey(rebac.TypeAssetLinks, replacement))
		require.NoError(t, err)
		require.Empty(t, grants)
		assertDiscoveryDerivationCount(t, db, target, 0)
		insertDiscoveryDerivation(t, db, replacement, source)
		assertDiscoveryDerivationCount(t, db, replacement, 1)
	}
	q, args, err := dialect.Delete("descriptor").Where(goqu.C("auth_uuid").Eq(source)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Exists(dialect.From("aas_identifier").Where(goqu.C("auth_uuid").Eq(replacement)))), &remains))
	require.True(t, remains)
	for _, db := range []*sql.DB{scopeA, scopeB} {
		assertDiscoveryDerivationCount(t, db, replacement, 0)
	}
	assertDiscoveryDeleteScopeState(t, scopeA, headA, target, 0)
	assertDiscoveryDeleteScopeState(t, scopeB, headB, target, 0)
}

func insertDiscoveryDerivation(t *testing.T, db *sql.DB, target, source string) {
	t.Helper()
	execDiscoveryDeleteFixture(t, db, dialect.Insert("rebac_derivation").Rows(goqu.Record{
		"object_type": rebac.TypeAssetLinks, "object_uuid": target, "source_type": rebac.TypeAASDescriptor, "source_uuid": source,
	}))
}

func assertDiscoveryDerivationCount(t *testing.T, db *sql.DB, target string, want int) {
	t.Helper()
	var count int
	require.NoError(t, readRow(t, db, dialect.From("rebac_derivation").Select(goqu.COUNT("*")).Where(goqu.C("object_uuid").Eq(target)), &count))
	require.Equal(t, want, count)
}

func insertDiscoveryDeleteScopeEvidence(t *testing.T, f *scopeFixture, db *sql.DB, scope, target string) string {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeAssetLinks, target)
	hash := sha256.Sum256([]byte(key))
	execDiscoveryDeleteFixture(t, db, dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": key, "revision": 17}))
	execDiscoveryDeleteFixture(t, db, dialect.Insert("rebac_invitation").Rows(goqu.Record{
		"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": key, "object_type": rebac.TypeAssetLinks,
		"object_uuid": target, "relation": "viewer", "expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "discovery-fixture",
	}))
	var ns string
	require.NoError(t, readRow(t, f.db, dialect.From(goqu.T("relationship_scope").Schema("basyx_enforcement")).
		Select("schema_name").Where(goqu.C("scope_name").Eq(scope)), &ns))
	return recordDeleteFixtureAudit(t, f.db, ns, key, rebac.AuditInvitationCreated, "discovery-fixture", "{}").Hash
}

func recordDeleteFixtureAudit(t *testing.T, db *sql.DB, ns, key, eventType, actor, details string) rebac.AuditEvent {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	ds := dialect.Select(goqu.Func("basyx_enforcement.stage_scoped_audit", ns, key,
		eventType, actor, goqu.Cast(goqu.V(details), "jsonb")))
	query, args, err := ds.Prepared(true).ToSQL()
	require.NoError(t, err)
	var raw []byte
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&raw))
	var event rebac.AuditEvent
	require.NoError(t, json.Unmarshal(raw, &event))
	require.NoError(t, rebac.CompleteScopedAudit(t.Context(), tx, event))
	require.NoError(t, tx.Commit())
	return event
}

func execDiscoveryDeleteFixture(t *testing.T, db *sql.DB, ds *goqu.InsertDataset) {
	t.Helper()
	query, args, err := ds.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
}

func assertDiscoveryDeleteScopeState(t *testing.T, db *sql.DB, expectedHead, target string, remaining int) {
	t.Helper()
	head, err := rebac.VerifyAuditTrail(t.Context(), db, nil, expectedHead)
	require.NoError(t, err)
	require.True(t, head.Valid)
	require.Equal(t, expectedHead, head.HeadHash)
	for _, name := range []string{"rebac_grant", "rebac_invitation", "rebac_object_revision", "rebac_audit_event"} {
		var n int
		desired := remaining
		if name == "rebac_audit_event" {
			desired = 1
		}
		require.NoError(t, readRow(t, db, dialect.From(goqu.T(name)).Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(rebac.ResourceKey(rebac.TypeAssetLinks, target))), &n))
		require.Equal(t, desired, n, name)
	}
}
