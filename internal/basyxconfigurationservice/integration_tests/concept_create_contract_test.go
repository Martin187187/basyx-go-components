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
	"strings"
	"sync"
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

const conceptCollection = "/concept-descriptions"

func TestConceptCreationUsesScopedWriterAcrossRepositories(t *testing.T) {
	t.Parallel()
	create := conceptWriteRule("conceptAuthor", conceptCollection, "CREATE")
	erase := conceptWriteRule("eraser", conceptCollection+"/*", "DELETE")
	insert := conceptWriteRule("putAuthor", conceptCollection+"/*", "CREATE")
	update := conceptWriteRule("putEditor", conceptCollection+"/*", "UPDATE")
	rules := []any{create, erase, insert, update, elementReadTestRule("conceptReader", "/query/concept-descriptions")}
	f, primary, issuer, repo, composed, _ := directCreateProcesses(t, "conceptdescriptionrepositoryservice", rules)
	for suffix, client := range map[string]environmentReadClient{"repo": repo, "composed": composed} {
		verifyConceptCreatePolicy(t, f, client, suffix)
	}
	verifyConceptCreatorScope(t, f, primary, issuer, repo, composed)
	verifyConcurrentConceptCreates(t, repo, composed)
	verifyConceptPuts(t, f, primary, issuer, repo, composed)
}

func conceptWriteRule(actor, route, right string) map[string]any {
	rule := elementReadTestRule(actor, route, "$cd#idShort")
	rule["ACL"].(map[string]any)["RIGHTS"] = []string{right}
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$cd#idShort", "Permitted")}}
	return rule
}

func postConcept(t *testing.T, client environmentReadClient, actor, id, name string) testenv.HTTPResult {
	t.Helper()
	doc := map[string]any{"modelType": "ConceptDescription", "id": id, "idShort": name,
		"administration": map[string]string{"version": "1", "createdAt": "2030-01-02T03:04:05.123456Z", "updatedAt": "2030-02-02T03:04:05Z"},
		"isCaseOf":       []any{map[string]any{"type": "ExternalReference", "keys": []any{map[string]string{"type": "GlobalReference", "value": "urn:related"}}}}}
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	return client.request(t, actor, http.MethodPost, conceptCollection, body, "")
}

func verifyConceptCreatePolicy(t *testing.T, f *scopeFixture, client environmentReadClient, suffix string) {
	t.Helper()
	id := "urn:concept:created:" + suffix
	ok := postConcept(t, client, "conceptAuthor", id, "Permitted")
	require.Equal(t, http.StatusCreated, ok.Status, string(ok.Body))
	require.NotEmpty(t, ok.Header.Get("ETag"))
	var stored string
	var created, updated time.Time
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("data", "administration_created_at", "administration_updated_at").Where(goqu.C("id").Eq(id)), &stored, &created, &updated))
	require.Equal(t, "2030-01-02T03:04:05.123456Z", created.UTC().Format(time.RFC3339Nano))
	require.Equal(t, "2030-02-02T03:04:05Z", updated.UTC().Format(time.RFC3339Nano))
	require.JSONEq(t, stored, string(ok.Body))
	require.Contains(t, stored, "urn:related")
	require.Contains(t, stored, "Permitted")
	require.Contains(t, stored, "creator")
	require.Equal(t, http.StatusConflict, postConcept(t, client, "conceptAuthor", id, "Disallowed").Status)
	require.Equal(t, http.StatusForbidden, postConcept(t, client, "conceptReader", id, "Permitted").Status)
	absent := id + ":denied"
	require.Equal(t, http.StatusForbidden, postConcept(t, client, "conceptAuthor", absent, "Disallowed").Status)
	var count int
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select(goqu.COUNT("*")).Where(goqu.C("id").Eq(absent)), &count))
	require.Zero(t, count)
}

func verifyConceptCreatorScope(t *testing.T, f *scopeFixture, alpha *sql.DB, issuer string, repo, peer environmentReadClient) {
	t.Helper()
	g := grant(rebac.RepositoryKey(rebac.TypeConceptDescription))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "creator", rebac.UserKey(issuer, "grantee"), issuer, "grantee"
	beta := f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	const id = "urn:concept:granted"
	require.Equal(t, http.StatusForbidden, postConcept(t, repo, "grantee", id, "Restricted").Status)
	require.True(t, insertGrant(t, alpha, g))
	created := postConcept(t, repo, "grantee", id, "Restricted")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	removeTestGrant(t, alpha, g)
	require.Equal(t, http.StatusForbidden, postConcept(t, peer, "grantee", id+":after", "Fresh").Status)
	require.Equal(t, http.StatusForbidden, postConcept(t, repo, "conceptAuthor", id, "Permitted").Status)
	body := resourceQueryBody(t, "$cd", []string{id}, "")
	for _, c := range []environmentReadClient{repo, peer} {
		res := c.request(t, "grantee", http.MethodPost, "/query/concept-descriptions", []byte(body), "")
		assertIdentifierResponse(t, res.Status, res.Body, []string{id}, "")
		point := c.request(t, "grantee", http.MethodGet, conceptCollection+"/"+common.EncodeString(id), nil, "")
		require.Equal(t, http.StatusOK, point.Status, string(point.Body))
		require.JSONEq(t, string(created.Body), string(point.Body))
	}
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("auth_uuid").Where(goqu.C("id").Eq(id)), &uid))
	var owners int
	ownersQuery := dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.Ex{"object_key": rebac.ResourceKey(rebac.TypeConceptDescription, uid), "relation": "owner", "subject_key": g.SubjectKey})
	require.NoError(t, readRow(t, alpha, ownersQuery, &owners))
	require.Equal(t, 1, owners)
	require.NoError(t, readRow(t, beta, ownersQuery, &owners))
	require.Zero(t, owners)
	verifyConceptDelete(t, f, issuer, []*sql.DB{alpha, beta}, repo, peer, id, uid, created.Header.Get("ETag"))
}

func conceptRelationCounts(t *testing.T, db *sql.DB, uid string) []int {
	t.Helper()
	var counts []int
	for _, relation := range []string{"rebac_grant", "rebac_invitation", "rebac_object_revision"} {
		var n int
		query := dialect.From(relation).Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(rebac.ResourceKey(rebac.TypeConceptDescription, uid)))
		require.NoError(t, readRow(t, db, query, &n))
		counts = append(counts, n)
	}
	return counts
}

func verifyConceptDelete(t *testing.T, f *scopeFixture, issuer string, scopes []*sql.DB, repo, peer environmentReadClient, id, uid, tag string) {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeConceptDescription, uid)
	g := grant(key)
	g.SubjectIssuer, g.SubjectName, g.SubjectKey = issuer, "peerOwner", rebac.UserKey(issuer, "peerOwner")
	require.True(t, insertGrant(t, scopes[1], g))
	var snapshots []rebac.AuditVerification
	for _, db := range scopes {
		snapshots = append(snapshots, seedScopedDeleteAudit(t, f, db))
		require.NoError(t, f.executeFixture(t.Context(), db, "concept_delete_relationships"))
		require.Equal(t, []int{1, 1, 1}, conceptRelationCounts(t, db, uid))
	}
	path := conceptCollection + "/" + common.EncodeString(id)
	remove := func(client environmentReadClient, actor, match string) testenv.HTTPResult {
		return client.request(t, actor, http.MethodDelete, path, nil, match)
	}
	for _, subject := range []string{"peerOwner", "conceptReader", "eraser"} {
		res := remove(repo, subject, tag)
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	res := remove(peer, "grantee", `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, res.Status, string(res.Body))
	for _, db := range scopes {
		require.Equal(t, []int{1, 1, 1}, conceptRelationCounts(t, db, uid))
	}
	res = remove(peer, "grantee", tag)
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	require.Empty(t, res.Body)
	require.Empty(t, res.Header.Get("ETag"))
	for i, db := range scopes {
		require.Equal(t, []int{0, 0, 0}, conceptRelationCounts(t, db, uid))
		chain, err := rebac.VerifyAuditTrail(t.Context(), db, nil, snapshots[i].HeadHash)
		require.NoError(t, err)
		require.Equal(t, snapshots[i], chain)
	}
	res = remove(repo, "eraser", "*")
	require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
	created := postConcept(t, peer, "conceptAuthor", id, "Permitted")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	var newUID string
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("auth_uuid").Where(goqu.C("id").Eq(id)), &newUID))
	require.NotEqual(t, uid, newUID)
	newTag := created.Header.Get("ETag")
	require.NotEqual(t, tag, newTag)
	require.Equal(t, http.StatusForbidden, remove(peer, "grantee", newTag).Status)
	require.Equal(t, http.StatusPreconditionFailed, remove(repo, "eraser", tag).Status)
	res = remove(repo, "eraser", newTag)
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
}

func verifyConcurrentConceptCreates(t *testing.T, first, second environmentReadClient) {
	t.Helper()
	var wg sync.WaitGroup
	status := make([]int, 2)
	for i, c := range []environmentReadClient{first, second} {
		wg.Go(func() { status[i] = postConcept(t, c, "conceptAuthor", "urn:concept:contested", "Permitted").Status })
	}
	wg.Wait()
	require.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, status)
}

func directCreateProcesses(t *testing.T, standalone string, rules []any) (*scopeFixture, *sql.DB, string, environmentReadClient, environmentReadClient, []byte) {
	t.Helper()
	issuer, issue := recorderTestIdentity(t)
	return directCreateProcessesWithIdentity(t, standalone, rules, issuer, issue)
}

func directCreateProcessesWithIdentity(t *testing.T, standalone string, rules []any, issuer string, issue func(string, string, time.Time) string, options ...string) (*scopeFixture, *sql.DB, string, environmentReadClient, environmentReadClient, []byte) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return directCreateProcessesWithRawPolicy(t, standalone, raw, issuer, issue, options...)
}

func directCreateProcessesWithRawPolicy(t *testing.T, standalone string, raw []byte, issuer string, issue func(string, string, time.Time) string, options ...string) (*scopeFixture, *sql.DB, string, environmentReadClient, environmentReadClient, []byte) {
	t.Helper()
	return startDirectCreateProcesses(t, newFixture(t), standalone, raw, issuer, issue, options...)
}

func startDirectCreateProcesses(t *testing.T, f *scopeFixture, standalone string, raw []byte, issuer string, issue func(string, string, time.Time) string, options ...string) (*scopeFixture, *sql.DB, string, environmentReadClient, environmentReadClient, []byte) {
	t.Helper()
	for _, name := range []string{"restrict_policy_follower", "isolated_admin_publisher"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	scopes := f.split()
	logins := []string{f.protected, f.old}
	if standalone == "submodelrepositoryservice" {
		manager := strings.TrimSuffix(f.alpha, "_a") + "_m"
		scopes[0].Managers = []string{manager}
		logins = append(logins, manager)
	}
	keys := f.installReadKeys(t, logins...)
	scopes[0].Controllers, scopes[0].Readers = []string{f.reader}, nil
	scopes[0].ProtectedReaders, scopes[0].ProtectedWriters = []string{f.protected}, []string{f.old}
	scopes[0].StartupPublisher = f.alpha
	require.NoError(t, f.migrate(t, scopes...))
	primary := f.service(t, f.alpha, "alpha")
	publisher, err := abacpolicy.NewRepository(primary, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "direct-create")
	require.NoError(t, err)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "RLS_PV_MANAGER_DSN=", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never", "REBAC_ENABLED=true",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + policyProcessDSN(f, f.reader),
		"RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected), "RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected])),
		"RLS_PV_PROTECTED_WRITER_DSN=" + policyProcessDSN(f, f.old), "RLS_PV_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.old]))}
	env = append(env, options...)
	if len(scopes[0].Managers) != 0 {
		manager := scopes[0].Managers[0]
		env = append(env, "RLS_PV_MANAGER_DSN="+policyProcessDSN(f, manager),
			"RLS_PV_MANAGER_BINDING_KEY_FILE="+privateFile(t, dir, "manager.key", []byte(keys[manager])))
	}
	repo := environmentReadClient{base: startPolicyService(t, processBinary(t, standalone), env), issue: issue}
	composed := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	writerKey, err := hex.DecodeString(keys[f.old])
	require.NoError(t, err)
	return f, primary, issuer, repo, composed, writerKey
}
