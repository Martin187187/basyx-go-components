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
	"fmt"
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

func TestScopedShellDeleteThroughOrdinaryServices(t *testing.T) {
	f, home, issuer, repository, environment, _ := directCreateProcesses(t, "aasrepositoryservice", shellDeleteRules())
	scopes := []*sql.DB{home, f.service(t, f.beta, "beta")}
	admin := grant("repository:aas")
	admin.Relation, admin.SubjectIssuer, admin.SubjectName = rebac.RelationAdmin, issuer, "repositoryAdmin"
	admin.SubjectKey = rebac.UserKey(issuer, admin.SubjectName)
	require.True(t, insertGrant(t, home, admin))
	var heads []string
	for _, db := range scopes {
		heads = append(heads, seedScopedDeleteAudit(t, f, db).HeadHash)
	}
	for _, entry := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", repository}, {"environment", environment}} {
		t.Run(entry.name, func(t *testing.T) {
			id := "urn:shell-delete:" + entry.name
			uid, oid := seedShellForDelete(t, f, id, issuer, scopes)
			verifyShellDeleteHTTP(t, f, entry.api, id, oid)
			verifyDeletedShellScope(t, scopes, heads, uid)
		})
	}
}

func shellDeleteRules() []any {
	all := elementReadTestRule("deleteAll", "/shells/*", "$aas#submodels[]")
	all["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	byName := elementReadTestRule("deleteByName", "/shells/*")
	byName["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	byName["FORMULA"] = map[string]any{"$and": []any{byName["FORMULA"], queryFieldEquals("$aas#idShort", "Other")}}
	independent := elementReadTestRule("deleteIndependent", "/shells/*")
	independent["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	claim := independent["FORMULA"]
	independent["FORMULA"] = map[string]any{"$and": []any{claim,
		map[string]any{"$or": []any{claim, queryFieldEquals("$aas#idShort", "Other")}}}}
	return []any{all, byName, independent, elementReadTestRule("observer", "/shells/*")}
}

func seedShellForDelete(t *testing.T, f *scopeFixture, id, issuer string, scopes []*sql.DB) (string, int64) {
	t.Helper()
	child := id + ":linked"
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("submodel").Rows(goqu.Record{"submodel_identifier": child, "id_short": "Child"}))
	refs := []types.IReference{types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, child)})}
	seedAppendShell(t, f, id, "Allowed", refs)
	seedAppendShell(t, f, id+":peer", "Other", refs)
	var owner, oid int64
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(id)), &owner))
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_element").Rows(goqu.Record{"id": owner, "content_type": "image/png", "value": "thumbnail.png"}))
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_data").Rows(goqu.Record{"id": owner, "file_oid": goqu.Func("lo_from_bytea", 0, []byte("fixture-thumbnail"))}))
	require.NoError(t, readRow(t, f.db, dialect.From("thumbnail_file_data").Select(goqu.Cast(goqu.C("file_oid"), "bigint")).Where(goqu.C("id").Eq(owner)), &oid))
	g := linkedResourceGrant(t, f, rebac.TypeAAS, id, issuer, "foreignOwner")
	for i, db := range scopes {
		if i == 1 {
			g.Relation = rebac.RelationOwner
		}
		require.True(t, insertGrant(t, db, g))
		execDiscoveryDeleteFixture(t, db, dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": g.ObjectKey, "revision": 17}))
		hash := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", g.ObjectKey, i)))
		execDiscoveryDeleteFixture(t, db, dialect.Insert("rebac_invitation").Rows(goqu.Record{
			"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": g.ObjectKey, "object_type": g.ObjectType,
			"object_uuid": g.ObjectUUID, "relation": "viewer", "expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "shell-delete-fixture",
		}))
	}
	return g.ObjectUUID, oid
}

func verifyShellDeleteHTTP(t *testing.T, f *scopeFixture, api environmentReadClient, id string, oid int64) {
	t.Helper()
	path := "/shells/" + common.EncodeString(id)
	missing := "/shells/" + common.EncodeString(id+":missing")
	get := func() testenv.HTTPResult {
		return api.request(t, "observer", http.MethodGet, path+"/$reference", nil, "")
	}
	before := get()
	require.Equal(t, http.StatusOK, before.Status)
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	denied := api.request(t, "deleteByName", http.MethodDelete, path, nil, "")
	absent := api.request(t, "deleteByName", http.MethodDelete, missing, nil, "")
	require.Equal(t, shellDeleteDenial(t, denied), shellDeleteDenial(t, absent))
	require.Equal(t, http.StatusForbidden, api.request(t, "foreignOwner", http.MethodDelete, path, nil, "").Status)
	for _, actor := range []string{"deleteAll", "deleteIndependent", "repositoryAdmin"} {
		notFound := api.request(t, actor, http.MethodDelete, missing, nil, "")
		require.Equal(t, http.StatusNotFound, notFound.Status, string(notFound.Body))
		require.Empty(t, notFound.Header.Get("ETag"))
	}
	require.Equal(t, http.StatusPreconditionFailed, api.request(t, "deleteAll", http.MethodDelete, path, nil, `"stale"`).Status)
	require.Equal(t, tag, get().Header.Get("ETag"))
	removed := api.request(t, "deleteAll", http.MethodDelete, path, nil, tag)
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	require.Empty(t, removed.Body)
	require.Empty(t, removed.Header.Get("ETag"))
	require.Equal(t, http.StatusNotFound, get().Status)
	checkShellDeleteStorage(t, f, id, oid)
}

func shellDeleteDenial(t *testing.T, response testenv.HTTPResult) map[string]any {
	t.Helper()
	require.Equal(t, http.StatusForbidden, response.Status, string(response.Body))
	require.Empty(t, response.Header.Get("ETag"))
	var result struct{ Messages []map[string]any }
	require.NoError(t, json.Unmarshal(response.Body, &result))
	require.Len(t, result.Messages, 1)
	delete(result.Messages[0], "timestamp")
	return result.Messages[0]
}

func checkShellDeleteStorage(t *testing.T, f *scopeFixture, id string, oid int64) {
	t.Helper()
	var n int
	require.NoError(t, readRow(t, f.db, dialect.From("pg_largeobject_metadata").Select(goqu.COUNT("*")).Where(goqu.Cast(goqu.C("oid"), "bigint").Eq(oid)), &n))
	require.Zero(t, n)
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select(goqu.COUNT("*")).Where(goqu.C("submodel_identifier").Eq(id+":linked")), &n))
	require.Equal(t, 1, n)
	require.NoError(t, readRow(t, f.db, dialect.From("aas_submodel_reference_key").Select(goqu.COUNT("*")).Where(goqu.C("value").Eq(id+":linked")), &n))
	require.Equal(t, 1, n)
}

func verifyDeletedShellScope(t *testing.T, scopes []*sql.DB, heads []string, uid string) {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeAAS, uid)
	for i, db := range scopes {
		for _, table := range []string{"rebac_grant", "rebac_invitation", "rebac_object_revision"} {
			var remaining int
			require.NoError(t, readRow(t, db, dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(key)), &remaining))
			require.Zero(t, remaining, table)
		}
		verified, err := rebac.VerifyAuditTrail(t.Context(), db, nil, heads[i])
		require.NoError(t, err)
		require.True(t, verified.Valid)
		require.Equal(t, heads[i], verified.HeadHash)
	}
}
