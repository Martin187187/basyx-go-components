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
	"sync"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func putConcept(t *testing.T, client environmentReadClient, actor, id, name, match, noneMatch string) testenv.HTTPResult {
	t.Helper()
	return putConceptDocument(t, client, actor, id, map[string]any{"modelType": "ConceptDescription", "id": id, "idShort": name}, match, noneMatch)
}

func putConceptDocument(t *testing.T, client environmentReadClient, actor, id string, doc map[string]any, match, noneMatch string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	if noneMatch != "" {
		headers["If-None-Match"] = noneMatch
	}
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	return testenv.DoHTTP(t, http.MethodPut, client.base+conceptCollection+"/"+common.EncodeString(id), body, headers)
}

func checkConceptPutResponse(t *testing.T, res testenv.HTTPResult, status int) {
	t.Helper()
	require.Equal(t, status, res.Status, string(res.Body))
	switch status {
	case http.StatusNoContent:
		require.Empty(t, res.Body)
		require.Empty(t, res.Header.Get("ETag"))
	case http.StatusCreated:
		require.Empty(t, res.Header.Get("ETag"))
		require.Contains(t, string(res.Body), "Permitted")
		require.Contains(t, string(res.Body), "creator")
	}
}

func verifyConceptPuts(t *testing.T, f *scopeFixture, alpha *sql.DB, issuer string, repo, peer environmentReadClient) {
	t.Helper()
	const id = "urn:fixture:concept:put"
	checkConceptPutResponse(t, putConcept(t, repo, "putEditor", id, "Permitted", "", ""), 403)
	checkConceptPutResponse(t, putConcept(t, repo, "putAuthor", id, "Restricted", "", ""), 403)
	checkConceptPutResponse(t, putConcept(t, repo, "putAuthor", id, "Permitted", "*", ""), 412)
	bad := map[string]any{"modelType": "ConceptDescription", "id": id + ":wrong", "idShort": "Permitted"}
	checkConceptPutResponse(t, putConceptDocument(t, repo, "putAuthor", id, bad, "", ""), 400)
	created := putConcept(t, repo, "putAuthor", id, "Permitted", "", "*")
	checkConceptPutResponse(t, created, 201)
	read := func(actor string) testenv.HTTPResult {
		return peer.request(t, actor, http.MethodGet, conceptCollection+"/"+common.EncodeString(id), nil, "")
	}
	stored := read("putAuthor")
	require.Equal(t, 200, stored.Status, string(stored.Body))
	require.JSONEq(t, string(created.Body), string(stored.Body))
	tag := stored.Header.Get("ETag")
	require.NotEmpty(t, tag)
	checkConceptPutResponse(t, putConcept(t, peer, "putEditor", id, "Permitted", "", "*"), 412)
	checkConceptPutResponse(t, putConcept(t, peer, "putEditor", id, "Restricted", tag, ""), 403)
	unchanged := read("putAuthor")
	require.JSONEq(t, string(created.Body), string(unchanged.Body))
	updated := putConcept(t, peer, "putEditor", id, "Permitted", tag, "")
	checkConceptPutResponse(t, updated, 204)
	newTag := read("putAuthor").Header.Get("ETag")
	require.NotEmpty(t, newTag)
	require.NotEqual(t, tag, newTag)
	require.NotContains(t, string(read("putAuthor").Body), "creator")
	checkConceptPutResponse(t, putConcept(t, repo, "putEditor", id, "Permitted", tag, ""), 412)
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("auth_uuid").Where(goqu.C("id").Eq(id)), &uid))
	g := grant(rebac.ResourceKey(rebac.TypeConceptDescription, uid))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "editor", rebac.UserKey(issuer, "scopeEditor"), issuer, "scopeEditor"
	beta := f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	checkConceptPutResponse(t, putConcept(t, repo, "scopeEditor", id, "Restricted", newTag, ""), 403)
	require.True(t, insertGrant(t, alpha, g))
	changed := putConcept(t, repo, "scopeEditor", id, "Restricted", newTag, "")
	checkConceptPutResponse(t, changed, 204)
	removeTestGrant(t, alpha, g)
	checkConceptPutResponse(t, putConcept(t, repo, "putEditor", id, "Permitted", "*", ""), 403)
	checkConceptPutResponse(t, putConcept(t, peer, "scopeEditor", id, "Permitted", "*", ""), 403)
	ownerUpdate := putConcept(t, peer, "putAuthor", id, "Permitted", read("putAuthor").Header.Get("ETag"), "")
	checkConceptPutResponse(t, ownerUpdate, 204)
	verifyConceptPutRevisions(t, f, repo)
	verifyConcurrentConceptPuts(t, repo, peer, id, read("putAuthor").Header.Get("ETag"))
}

func verifyConcurrentConceptPuts(t *testing.T, first, second environmentReadClient, id, tag string) {
	t.Helper()
	for _, kind := range []string{"create", "replace"} {
		var wg sync.WaitGroup
		status := make([]int, 2)
		for i, c := range []environmentReadClient{first, second} {
			wg.Go(func() {
				if kind == "create" {
					status[i] = putConcept(t, c, "putAuthor", id+":race", "Permitted", "", "*").Status
				} else {
					status[i] = putConcept(t, c, "putEditor", id, "Permitted", tag, "").Status
				}
			})
		}
		wg.Wait()
		success := http.StatusNoContent
		if kind == "create" {
			success = http.StatusCreated
		}
		require.ElementsMatch(t, []int{success, 412}, status)
	}
}

func verifyConceptPutRevisions(t *testing.T, f *scopeFixture, client environmentReadClient) {
	t.Helper()
	const imported = "urn:fixture:concept:import-without-revision"
	q, args, err := dialect.Insert("concept_description").Rows(goqu.Record{"id": imported, "id_short": "Permitted", "data": `{"modelType":"ConceptDescription","id":"urn:fixture:concept:import-without-revision","idShort":"Permitted"}`}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	const created = "urn:fixture:concept:fresh-revision"
	checkConceptPutResponse(t, putConcept(t, client, "putAuthor", created, "Permitted", "", ""), 201)
	seq := func() int64 {
		var value int64
		require.NoError(t, readRow(t, f.db, dialect.From("basyx_resource_revision_seq").Select("last_value"), &value))
		return value
	}
	for _, id := range []string{imported, created} {
		before := seq()
		checkConceptPutResponse(t, putConcept(t, client, "putEditor", id, "Permitted", `"stale"`, ""), 412)
		require.Equal(t, before, seq())
		checkConceptPutResponse(t, putConcept(t, client, "putEditor", id, "Permitted", "*", ""), 204)
		var revision int64
		require.NoError(t, readRow(t, f.db, dialect.From("resource_revision").Select("revision").
			Where(goqu.Ex{"kind": "conceptDescription", "identifier": id}), &revision))
		require.Equal(t, before+2, revision)
	}
}
