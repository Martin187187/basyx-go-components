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
	"net/http"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func linkedSubmodelDeleteRules() []any {
	const shellRoute, linkedRoute = "/shells/*", "/shells/*/submodels/*"
	rule := func(actor, right, route string, condition map[string]any) map[string]any {
		rule := elementReadTestRule(actor, route)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{right}
		if condition != nil {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], condition}}
		}
		return rule
	}
	return []any{
		elementReadTestRule("observe", shellRoute), elementReadTestRule("observe", linkedRoute),
		rule("allowed", "UPDATE", shellRoute, nil), rule("allowed", "DELETE", linkedRoute, nil),
		rule("parentOnly", "UPDATE", shellRoute, nil),
		rule("targetOnly", "DELETE", linkedRoute, nil),
		rule("hiddenShell", "UPDATE", shellRoute, queryFieldEquals("$aas#idShort", "Hidden")),
		rule("hiddenShell", "DELETE", linkedRoute, nil),
		rule("hiddenTarget", "UPDATE", shellRoute, nil),
		rule("hiddenTarget", "DELETE", linkedRoute, queryFieldEquals("$sm#idShort", "Hidden")),
	}
}

func TestProtectedLinkedSubmodelDelete(t *testing.T) {
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "aasrepositoryservice", linkedSubmodelDeleteRules())
	other := f.service(t, f.beta, "beta")
	historyHome := seedScopedDeleteAudit(t, f, home)
	historyOther := seedScopedDeleteAudit(t, f, other)
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			target, shell, peer, dangling, unlinked := seedLinkedRootValuePatch(t, f, "delete-"+mount.name)
			tag := checkLinkedSubmodelDeleteDenials(t, f, mount.api, target, shell, peer, dangling, unlinked)
			verifyLinkedSubmodelDeleteScopes(t, f, home, other, issuer, mount.api, target, shell, peer, tag)
			verifyLinkedDeleteAudit(t, home, historyHome)
			verifyLinkedDeleteAudit(t, other, historyOther)
		})
	}
}

func checkLinkedSubmodelDeleteDenials(t *testing.T, f *scopeFixture, api environmentReadClient,
	target, shell, peer, dangling, unlinked string,
) string {
	t.Helper()
	path := linkedFullPath(shell, target)
	targetView := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, targetView.Status, string(targetView.Body))
	tag := targetView.Header.Get("ETag")
	require.NotEmpty(t, tag)
	parentView := api.request(t, "observe", http.MethodGet, "/shells/"+common.EncodeString(shell), nil, "")
	require.Equal(t, http.StatusOK, parentView.Status, string(parentView.Body))
	parentTag := parentView.Header.Get("ETag")
	require.NotEmpty(t, parentTag)
	require.NotEqual(t, tag, parentTag)
	before, peers := snapshotAppendState(t, f, shell), appendStoredRefs(t, f, peer)
	for _, c := range []struct {
		actor, url, tag, detail string
		status                  int
	}{
		{"targetOnly", path, "", "AUTH-SUPERPATHSHELL-DENIED", http.StatusForbidden},
		{"parentOnly", path, "", "", http.StatusForbidden},
		{"hiddenTarget", path, `"stale"`, "SMREPO-DELSM-ABACDENIED", http.StatusForbidden},
		{"hiddenShell", path, "", "AASREPO-CHECKDELSMREF-NOTFOUND", http.StatusNotFound},
		{"hiddenShell", linkedFullPath(shell, unlinked), "", "AASREPO-CHECKDELSMREF-NOTFOUND", http.StatusNotFound},
		{"allowed", linkedFullPath(shell, unlinked), "", "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND", http.StatusNotFound},
		{"allowed", linkedFullPath(shell, dangling), "", "SMREPO-DELSM-NOTFOUND", http.StatusNotFound},
		{"allowed", linkedFullPath("urn:fixture:linked-delete:missing", target), "", "AASREPO-CHECKDELSMREF-AASNOTFOUND", http.StatusNotFound},
		{"allowed", path, parentTag, "", http.StatusPreconditionFailed},
		{"allowed", path, `"stale"`, "", http.StatusPreconditionFailed},
	} {
		got := api.request(t, c.actor, http.MethodDelete, c.url, nil, c.tag)
		require.Equal(t, c.status, got.Status, "%s %s: %s", c.actor, c.url, got.Body)
		require.Contains(t, string(got.Body), c.detail)
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, before, snapshotAppendState(t, f, shell))
		require.Equal(t, peers, appendStoredRefs(t, f, peer))
		require.Equal(t, 1, countCreatedRows(t, f.db, target))
	}
	return tag
}

func verifyLinkedSubmodelDeleteScopes(t *testing.T, f *scopeFixture, home, other *sql.DB, issuer string,
	api environmentReadClient, target, shell, peer, tag string,
) {
	t.Helper()
	grant := func(db *sql.DB, kind, id, actor, relation string) rebac.Grant {
		g := linkedResourceGrant(t, f, kind, id, issuer, actor)
		g.Relation = relation
		require.True(t, insertGrant(t, db, g))
		return g
	}
	active := grant(home, rebac.TypeSubmodel, target, "scopeEraser", rebac.RelationOwner)
	addressed := grant(home, rebac.TypeAAS, shell, "scopeEraser", rebac.RelationEditor)
	grant(other, rebac.TypeSubmodel, target, "foreignEraser", rebac.RelationOwner)
	grant(other, rebac.TypeAAS, shell, "foreignEraser", rebac.RelationEditor)
	grant(home, rebac.TypeAAS, shell, "revokedEraser", rebac.RelationEditor)
	revoked := grant(home, rebac.TypeSubmodel, target, "revokedEraser", rebac.RelationOwner)
	scopes := []*sql.DB{home, other}
	for _, db := range scopes {
		seedLinkedDeleteScope(t, db, active, addressed)
	}
	path := linkedFullPath(shell, target)
	before, peers := snapshotAppendState(t, f, shell), appendStoredRefs(t, f, peer)
	verifyLinkedDeleteGrantRevocation(t, f, home, api, revoked, path, tag)
	snapshots := []map[string]int{deleteRelationCounts(t, home, active.ObjectUUID), deleteRelationCounts(t, other, active.ObjectUUID)}
	for _, actor := range []string{"foreignEraser", "revokedEraser"} {
		got := api.request(t, actor, http.MethodDelete, path, nil, tag)
		require.Equal(t, http.StatusForbidden, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
	}
	stale := api.request(t, "scopeEraser", http.MethodDelete, path, nil, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	require.Equal(t, before, snapshotAppendState(t, f, shell))
	require.Equal(t, peers, appendStoredRefs(t, f, peer))
	for i, db := range scopes {
		require.Equal(t, snapshots[i], deleteRelationCounts(t, db, active.ObjectUUID))
	}
	got := api.request(t, "scopeEraser", http.MethodDelete, path, nil, tag)
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	require.Empty(t, got.Body)
	require.Empty(t, got.Header.Get("ETag"))
	require.Zero(t, countCreatedRows(t, f.db, target))
	require.Equal(t, before.references[1:], appendStoredRefs(t, f, shell))
	require.Less(t, before.revision.Int64, appendRootRevision(t, f, shell))
	require.Equal(t, peers, appendStoredRefs(t, f, peer))
	for _, db := range scopes {
		for table, count := range deleteRelationCounts(t, db, active.ObjectUUID) {
			require.Zero(t, count, table)
		}
	}
}

func seedLinkedDeleteScope(t *testing.T, db *sql.DB, owner, shell rebac.Grant) {
	t.Helper()
	child := owner
	child.Relation = rebac.RelationEditor
	child.ObjectType, child.ElementPath = rebac.TypeElement, "Reading"
	child.ObjectKey = rebac.ElementKey(owner.ObjectUUID, child.ElementPath)
	require.True(t, insertGrant(t, db, child))
	shellFixtureApproval(t, db, owner.ObjectUUID, shell.ObjectUUID, true)
	hash := sha256.Sum256([]byte(owner.ObjectUUID))
	for _, rows := range []*goqu.InsertDataset{
		dialect.Insert("rebac_invitation").Rows(goqu.Record{
			"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": owner.ObjectKey,
			"object_type": owner.ObjectType, "object_uuid": owner.ObjectUUID, "relation": rebac.RelationViewer,
			"expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "fixture",
		}),
		dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": child.ObjectKey, "revision": 3}),
	} {
		query, args, err := rows.Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}
}

func verifyLinkedDeleteGrantRevocation(t *testing.T, f *scopeFixture, home *sql.DB, api environmentReadClient,
	revoked rebac.Grant, path, tag string,
) {
	t.Helper()
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, revoked))
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- api.request(t, "revokedEraser", http.MethodDelete, path, nil, tag) }()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	got := <-done
	require.Equal(t, http.StatusForbidden, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
}

func verifyLinkedDeleteAudit(t *testing.T, db *sql.DB, baseline rebac.AuditVerification) {
	t.Helper()
	current, err := rebac.VerifyAuditTrail(t.Context(), db, nil, baseline.HeadHash)
	require.NoError(t, err)
	require.Equal(t, baseline, current)
}
