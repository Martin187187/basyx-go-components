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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func submodelElementDeleteRules() []any {
	rules := []any{elementReadTestRule("observe", "/shells/*")}
	for _, route := range []string{"/submodels/*/submodel-elements/*", "/shells/*/submodels/*/submodel-elements/*"} {
		rule := func(actor string) map[string]any {
			rule := elementReadTestRule(actor, route)
			rule["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
			return rule
		}
		denied := rule("fieldDenied")
		denied["FORMULA"] = map[string]any{"$and": []any{denied["FORMULA"], queryFieldEquals("$sm#idShort", "Hidden")}}
		rules = append(rules, elementReadTestRule("observe", route), rule("eraser"), denied)
	}
	return append(rules, elementReadTestRule("eraser", "/shells/*"), elementReadTestRule("fieldDenied", "/shells/*"))
}

func TestProtectedSubmodelElementDelete(t *testing.T) {
	f, home, issuer, direct, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", submodelElementDeleteRules())
	peer := f.service(t, f.beta, "beta")
	historyHome := seedScopedDeleteAudit(t, f, home)
	historyPeer := seedScopedDeleteAudit(t, f, peer)
	for _, mount := range []struct {
		name string
		api  environmentReadClient
		link bool
	}{{"repository", direct, false}, {"environment-direct", environment, false}, {"environment-linked", environment, true}} {
		t.Run(mount.name, func(t *testing.T) {
			id, shell := seedElementDeleteTree(t, f, mount.name)
			root := "/submodels/" + common.EncodeString(id)
			if mount.link {
				root = linkedFullPath(shell, id)
			}
			checkElementDeleteParities(t, f, mount.api, root, id)
			verifyElementDeleteScopes(t, f, home, peer, issuer, mount.api, root, id, shell)
			verifyLinkedDeleteAudit(t, home, historyHome)
			verifyLinkedDeleteAudit(t, peer, historyPeer)
		})
	}
}

func seedElementDeleteTree(t *testing.T, f *scopeFixture, mount string) (string, string) {
	t.Helper()
	id, shell := "urn:fixture:element-delete:"+mount, "urn:fixture:element-delete:shell:"+mount
	sm := types.NewSubmodel(id)
	label := "Visible"
	sm.SetIDShort(&label)
	property := func(id string) types.IProperty {
		value := "initial"
		p := types.NewProperty(types.DataTypeDefXSDString)
		if id != "" {
			p.SetIDShort(&id)
		}
		p.SetValue(&value)
		return p
	}
	tree, treeName, listName := types.NewSubmodelElementCollection(), "Bundle", "Series"
	tree.SetIDShort(&treeName)
	list := types.NewSubmodelElementList(types.AASSubmodelElementsProperty)
	list.SetIDShort(&listName)
	valueType := types.DataTypeDefXSDString
	list.SetValueTypeListElement(&valueType)
	list.SetValue([]types.ISubmodelElement{property(""), property("")})
	tree.SetValue([]types.ISubmodelElement{property("Reading"), list})
	sm.SetSubmodelElements([]types.ISubmodelElement{tree, property("Single"), property("BundleMore")})
	storeMetadataFixture(t, f, sm)
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)})
	seedAppendShell(t, f, shell, "FixtureShell", []types.IReference{ref})
	return id, shell
}

func checkElementDeleteParities(t *testing.T, f *scopeFixture, api environmentReadClient, root, id string) {
	t.Helper()
	path := root + "/submodel-elements/"
	before := storedElementDeletePaths(t, f, id)
	tag := elementDeleteTag(t, api, path+"Single")
	for _, c := range []struct {
		actor, element, validator string
		status                    int
	}{
		{"fieldDenied", "Single", `"stale"`, http.StatusForbidden},
		{"fieldDenied", "Missing", "", http.StatusNotFound},
		{"eraser", "Single", `"stale"`, http.StatusPreconditionFailed},
		{"eraser", "Missing", "", http.StatusNotFound},
		{"eraser", "Bundle.Series[0]", tag, http.StatusServiceUnavailable},
	} {
		got := api.request(t, c.actor, http.MethodDelete, path+c.element, nil, c.validator)
		require.Equal(t, c.status, got.Status, "%s %s: %s", c.actor, c.element, got.Body)
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, before, storedElementDeletePaths(t, f, id))
	}
	deleted := api.request(t, "eraser", http.MethodDelete, path+"Single", nil, tag)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	require.Empty(t, deleted.Header.Get("ETag"))
	require.Empty(t, deleted.Body)
	delete(before, "Single")
	require.Equal(t, before, storedElementDeletePaths(t, f, id))
	require.NotEqual(t, tag, elementDeleteTag(t, api, path+"Bundle"))
}

func storedElementDeletePaths(t *testing.T, f *scopeFixture, id string) map[string]int64 {
	t.Helper()
	q := dialect.From(goqu.T("submodel_element").As("e")).Select(goqu.I("e.idshort_path"), goqu.I("e.id")).
		Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("e.submodel_id").Eq(goqu.I("s.id")))).Where(goqu.I("s.submodel_identifier").Eq(id))
	query, args, err := q.Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	state := map[string]int64{}
	for rows.Next() {
		var path string
		var physical int64
		require.NoError(t, rows.Scan(&path, &physical))
		state[path] = physical
	}
	require.NoError(t, rows.Err())
	return state
}

func elementDeleteTag(t *testing.T, api environmentReadClient, path string) string {
	t.Helper()
	res := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	tag := res.Header.Get("ETag")
	require.NotEmpty(t, tag)
	return tag
}

func verifyElementDeleteScopes(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer string,
	api environmentReadClient, root, id, shell string,
) {
	t.Helper()
	for _, actor := range []string{"parentEditor", "targetEditor", "revoked", "foreignEditor"} {
		db := home
		if actor == "foreignEditor" {
			db = peer
		}
		require.True(t, insertGrant(t, db, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, actor)))
	}
	grant := linkedResourceGrant(t, f, rebac.TypeSubmodel, id, issuer, "parentEditor")
	member := grant.ObjectUUID
	parent := storeDeleteElementGrant(t, home, grant, "Bundle", "parentEditor", rebac.RelationEditor)
	storeDeleteElementGrant(t, home, grant, "Bundle.Reading", "targetEditor", rebac.RelationEditor)
	storeDeleteElementGrant(t, peer, grant, "Bundle", "foreignEditor", rebac.RelationEditor)
	revoked := storeDeleteElementGrant(t, home, grant, "Bundle", "revoked", rebac.RelationEditor)
	scopes := []*sql.DB{home, peer}
	for _, db := range scopes {
		storeDeleteElementGrant(t, db, grant, "Bundle.Series[1]", "descendant", rebac.RelationViewer)
		storeDeleteElementGrant(t, db, grant, "BundleMore", "neighbor", rebac.RelationViewer)
		seedDeleteElementInvitation(t, db, member, "Bundle.Reading")
		seedDeleteElementInvitation(t, db, member, "Bundle.Series[1]")
	}
	path := root + "/submodel-elements/"
	tag := elementDeleteTag(t, api, path+"Bundle.Reading")
	before := storedElementDeletePaths(t, f, id)
	for _, actor := range []string{"targetEditor", "foreignEditor"} {
		res := api.request(t, actor, http.MethodDelete, path+"Bundle.Reading", nil, tag)
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	verifyElementDeleteRevocation(t, f, home, api, revoked, path+"Bundle.Reading", tag)
	require.Equal(t, before, storedElementDeletePaths(t, f, id))
	nested := api.request(t, "parentEditor", http.MethodDelete, path+"Bundle.Reading", nil, tag)
	require.Equal(t, http.StatusNoContent, nested.Status, string(nested.Body))
	require.Len(t, mustGrants(t, home, parent.ObjectKey), 1)
	for _, db := range scopes {
		verifyDeletedElementRelations(t, db, member, "Bundle.Reading")
		require.Len(t, mustGrants(t, db, rebac.ElementKey(member, "Bundle.Series[1]")), 1)
	}
	tag = elementDeleteTag(t, api, path+"Bundle")
	tree := api.request(t, "eraser", http.MethodDelete, path+"Bundle", nil, tag)
	require.Equal(t, http.StatusNoContent, tree.Status, string(tree.Body))
	require.Empty(t, tree.Header.Get("ETag"))
	require.Equal(t, map[string]int64{"BundleMore": before["BundleMore"]}, storedElementDeletePaths(t, f, id))
	for _, db := range scopes {
		verifyDeletedElementRelations(t, db, member, "Bundle")
		verifyDeletedElementRelations(t, db, member, "Bundle.Series[1]")
		require.Len(t, mustGrants(t, db, rebac.ElementKey(member, "BundleMore")), 1)
	}
}

func verifyElementDeleteRevocation(t *testing.T, f *scopeFixture, home *sql.DB, api environmentReadClient,
	revoked rebac.Grant, path, tag string,
) {
	t.Helper()
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, revoked))
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- api.request(t, "revoked", http.MethodDelete, path, nil, tag) }()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
}

func storeDeleteElementGrant(t *testing.T, db *sql.DB, source rebac.Grant, path, actor, relation string) rebac.Grant {
	t.Helper()
	source.ObjectType, source.ElementPath = rebac.TypeElement, path
	source.ObjectKey = rebac.ElementKey(source.ObjectUUID, path)
	source.SubjectName, source.SubjectKey, source.Relation = actor, rebac.UserKey(source.SubjectIssuer, actor), relation
	require.True(t, insertGrant(t, db, source))
	return source
}

func seedDeleteElementInvitation(t *testing.T, db *sql.DB, owner, path string) {
	t.Helper()
	object := rebac.ElementKey(owner, path)
	hash := sha256.Sum256([]byte(object))
	for _, rows := range []*goqu.InsertDataset{
		dialect.Insert("rebac_invitation").Rows(goqu.Record{
			"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": object, "object_type": rebac.TypeElement,
			"object_uuid": owner, "element_path": path, "relation": rebac.RelationViewer,
			"expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "fixture",
		}),
		dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": object, "revision": 3}),
	} {
		query, args, err := rows.Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}
}

func verifyDeletedElementRelations(t *testing.T, db *sql.DB, owner, path string) {
	t.Helper()
	key := rebac.ElementKey(owner, path)
	require.Empty(t, mustGrants(t, db, key))
	for _, table := range []string{"rebac_invitation", "rebac_object_revision"} {
		var n int
		q := dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(key))
		require.NoError(t, readRow(t, db, q, &n))
		require.Zero(t, n, table)
	}
}
