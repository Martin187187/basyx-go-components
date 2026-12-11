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
	"strings"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/doug-martin/goqu/v9/exp"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

type dppMemberIdentity struct{ shell, metadata, content string }

func elementMemberIdentity(t *testing.T, f *scopeFixture) dppMemberIdentity {
	t.Helper()
	return passportMemberIdentity(t, f, elementDPPID)
}

func passportMemberIdentity(t *testing.T, f *scopeFixture, id string) dppMemberIdentity {
	t.Helper()
	var ids dppMemberIdentity
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id)), &ids.shell))
	member := dialect.From("submodel").Select("auth_uuid").Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), id+"/submodels/"))
	require.NoError(t, readRow(t, f.db, member.Where(goqu.C("id_short").Eq("DppMetadata")), &ids.metadata))
	require.NoError(t, readRow(t, f.db, member.Where(goqu.C("id_short").Neq("DppMetadata")), &ids.content))
	return ids
}

func (ids dppMemberIdentity) assign(t *testing.T, db *sql.DB, issuer, actor, relation string, keys ...string) {
	t.Helper()
	objects := map[string]string{"shell": "aas:" + ids.shell, "metadata": "submodel:" + ids.metadata, "content": "submodel:" + ids.content, "repoAAS": "repository:aas", "repoSM": "repository:submodel"}
	for _, key := range keys {
		g := grant(objects[key])
		g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = actor, issuer, rebac.UserKey(issuer, actor), relation
		if group, found := strings.CutPrefix(actor, "group:"); found {
			g.SubjectType, g.SubjectName, g.SubjectKey = "group", group, rebac.GroupKey(issuer, group)
		}
		require.True(t, insertGrant(t, db, g))
	}
}

func (ids dppMemberIdentity) approve(t *testing.T, db *sql.DB) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, sub := range []string{ids.metadata, ids.content} {
		require.NoError(t, rebac.InsertSubmodelLink(t.Context(), tx, rebac.SubmodelLink{SubmodelUUID: sub, AASUUID: ids.shell, ApprovedBy: "integration-operator"}))
	}
	require.NoError(t, tx.Commit())
}

type dppRelationshipCase struct {
	subject, relation string
	grants            []string
	status            int
	hidden            bool
}

func verifyDPPElementRelationships(t *testing.T, reference, guard sequenceEndpoint, scope, other *sql.DB, issuer, grouped string, token dppToken) {
	t.Helper()
	cases := []dppRelationshipCase{
		{"noRelation", "", nil, 403, false},
		{"contentEditor", "editor", []string{"content"}, 403, false},
		{"memberEditors", "editor", []string{"metadata", "content"}, 403, false},
		{"jointViewer", "viewer", []string{"shell", "metadata", "content"}, 403, false},
		{"passportEditor", "editor", []string{"shell"}, 404, false},
		{"passportAndMeta", "editor", []string{"shell", "metadata"}, 404, false},
		{"passportAndContent", "editor", []string{"shell", "content"}, 404, false},
		{"allEditors", "editor", []string{"shell", "metadata", "content"}, 200, false},
		{"allAdministrators", "admin", []string{"repoAAS", "repoSM"}, 200, false},
		{"shellAdministrator", "admin", []string{"repoAAS"}, 404, false},
		{"memberAdministrator", "admin", []string{"repoSM"}, 403, false},
		{"elementMasked", "editor", []string{"shell", "metadata"}, 200, true},
		{"restoredElement", "editor", []string{"shell", "content"}, 200, false},
		{"outsideEditor", "", nil, 403, false},
	}
	baseIDs, protectedIDs := elementMemberIdentity(t, reference.f), elementMemberIdentity(t, guard.f)
	protectedIDs.assign(t, other, issuer, "outsideEditor", "owner", "shell", "metadata", "content")
	for _, row := range cases {
		baseIDs.assign(t, reference.f.db, issuer, row.subject, row.relation, row.grants...)
		protectedIDs.assign(t, scope, issuer, row.subject, row.relation, row.grants...)
		switch row.subject {
		case "jointViewer", "allEditors", "allAdministrators":
			compareDPPRelationshipRead(t, reference.url, guard.url, row.subject, 200, token)
		case "passportEditor", "passportAndContent":
			compareDPPRelationshipRead(t, reference.url, guard.url, row.subject, 404, token)
		case "outsideEditor", "noRelation":
			compareDPPRelationshipRead(t, reference.url, guard.url, row.subject, 403, token)
		}
		t.Run(row.subject, func(t *testing.T) { compareRelationshipElement(t, reference.url, guard.url, token, row, true) })
	}
	baseIDs.assign(t, reference.f.db, issuer, "group:passport-producers", "editor", "shell", "metadata", "content")
	protectedIDs.assign(t, scope, issuer, "group:passport-producers", "editor", "shell", "metadata", "content")
	t.Run("verified_group_and_hashed_actor", func(t *testing.T) {
		compareRelationshipElement(t, reference.url, guard.url, token, dppRelationshipCase{subject: grouped, status: 200}, true)
	})
	baseIDs.approve(t, reference.f.db)
	protectedIDs.approve(t, scope)
	compareDPPRelationshipRead(t, reference.url, guard.url, "passportEditor", 200, token)
	inherited := dppRelationshipCase{subject: "passportEditor", status: 200}
	t.Run("inherited_update", func(t *testing.T) { compareRelationshipElement(t, reference.url, guard.url, token, inherited, true) })
	t.Run("revoke_while_mutation_waits", func(t *testing.T) { checkDPPElementLinkRevocation(t, guard, scope, protectedIDs.content, token) })
	revokeCreatedMemberLink(t, reference.f.db, elementContentIdentifier(t, reference.f))
	inherited.status = 404
	compareDPPRelationshipRead(t, reference.url, guard.url, "passportEditor", 404, token)
	t.Run("revoked_approval", func(t *testing.T) { compareRelationshipElement(t, reference.url, guard.url, token, inherited, true) })
}

func checkDPPElementLinkRevocation(t *testing.T, service sequenceEndpoint, scope *sql.DB, member string, token dppToken) {
	t.Helper()
	get := func() testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, service.url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
	}
	before := get()
	require.Equal(t, 200, before.Status, string(before.Body))
	tx, err := scope.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	links, err := rebac.DeleteSubmodelLinks(t.Context(), tx, goqu.C("submodel_uuid").Eq(goqu.L("?::uuid", member)))
	require.NoError(t, err)
	require.Len(t, links, 1)
	headers := dppHeaders(token, "passportEditor")
	headers["If-Match"] = "*"
	result := make(chan testenv.HTTPResult, 1)
	go func() {
		result <- testenv.DoHTTP(t, http.MethodPatch, service.url+elementPatchPath(), []byte(`"pending"`), headers)
	}()
	waitForDPPDatabaseBlock(t, service.f, service.f.old, result)
	require.NoError(t, tx.Commit())
	got := <-result
	require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
	after := get()
	require.Equal(t, before.Body, after.Body)
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
}

func compareRelationshipElement(t *testing.T, ref, guard string, token dppToken, row dppRelationshipCase, compareValidator bool) {
	t.Helper()
	var original testenv.HTTPResult
	for i, url := range []string{ref, guard} {
		before := testenv.DoHTTP(t, http.MethodGet, url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
		require.Equal(t, 200, before.Status, string(before.Body))
		headers := dppHeaders(token, row.subject)
		headers["If-Match"] = "*"
		value, err := json.Marshal(row.subject)
		require.NoError(t, err)
		got := testenv.DoHTTP(t, http.MethodPatch, url+elementPatchPath(), value, headers)
		after := testenv.DoHTTP(t, http.MethodGet, url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
		require.Equal(t, 200, after.Status, string(after.Body))
		require.Equal(t, row.status, got.Status, string(got.Body))
		if row.status != http.StatusOK {
			require.Empty(t, got.Header.Get("ETag"))
			require.Equal(t, before.Body, after.Body)
			require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
		} else {
			require.NotEmpty(t, got.Header.Get("ETag"))
			require.NotEqual(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
			conditionalHeaders := dppHeaders(token, "reviewer")
			conditionalHeaders["If-None-Match"] = after.Header.Get("ETag")
			verified := testenv.DoHTTP(t, http.MethodGet, url+elementDPPRoute, nil, conditionalHeaders)
			require.Equal(t, http.StatusNotModified, verified.Status, string(verified.Body))
			if row.hidden {
				require.Empty(t, got.Body)
			} else {
				require.JSONEq(t, string(value), string(got.Body))
			}
			var doc map[string]any
			require.NoError(t, json.Unmarshal(after.Body, &doc))
			require.Equal(t, map[string]any{"Pressure": row.subject, "Retained": "unchanged"}, doc[compoundSection])
		}
		if i == 0 {
			original = got
			continue
		}
		if compareValidator {
			require.Equal(t, original.Header.Get("ETag"), got.Header.Get("ETag"))
		}
		if got.Status >= 400 {
			require.Equal(t, directDPPError(t, original.Body), directDPPError(t, got.Body))
		} else {
			require.Equal(t, original.Body, got.Body)
		}
	}
}

func verifyExternalElementWitness(t *testing.T, reference, guarded sequenceEndpoint, scope *sql.DB, issuer string, token dppToken) {
	t.Helper()
	const actor = "externalMemberEditor"
	seedExternalElementWitnesses(t, reference.f, reference.f.db, issuer, actor)
	candidate := seedExternalElementWitnesses(t, guarded.f, scope, issuer, actor)
	// The guarded-only rollback and revocation tests have already advanced that
	// database's revision sequence. Check each update's validator in its own arm.
	compareRelationshipElement(t, reference.url, guarded.url, token, dppRelationshipCase{
		subject: actor, status: http.StatusOK,
	}, false)
	member := elementMemberIdentity(t, guarded.f).content
	verifyExternalShellFirst(t, guarded, candidate[0], member, actor, token)

	changed := revokeExternalElementWitness(t, guarded, scope, candidate[0], member, actor, `"replacement"`, token)
	require.Equal(t, http.StatusOK, changed.Status, string(changed.Body))
	require.JSONEq(t, `"replacement"`, string(changed.Body))
	require.NotEmpty(t, changed.Header.Get("ETag"))
	read := func() testenv.HTTPResult {
		return testenv.DoHTTP(t, http.MethodGet, guarded.url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
	}
	before := read()
	rejected := revokeExternalElementWitness(t, guarded, scope, candidate[1], member, actor, `"revoked"`, token)
	require.Equal(t, http.StatusNotFound, rejected.Status, string(rejected.Body))
	require.Empty(t, rejected.Header.Get("ETag"))
	after := read()
	require.Equal(t, before.Body, after.Body)
	require.NotEmpty(t, before.Header.Get("ETag"))
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
}

func seedExternalElementWitnesses(t *testing.T, f *scopeFixture, scope *sql.DB, issuer, actor string) [2]string {
	t.Helper()
	ids := elementMemberIdentity(t, f)
	ids.assign(t, scope, issuer, actor, rebac.RelationEditor, "shell", "metadata")
	content := elementContentIdentifier(t, f)
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, content)})
	var witnesses [2]string
	for i, shell := range []string{"urn:fixture:dpp:external:first", "urn:fixture:dpp:external:second"} {
		seedAppendShell(t, f, shell, "ExternalReference", []types.IReference{ref})
		grant := linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, actor)
		grant.Relation = rebac.RelationEditor
		require.True(t, insertGrant(t, scope, grant))
		shellFixtureApproval(t, scope, ids.content, grant.ObjectUUID, true)
		witnesses[i] = grant.ObjectUUID
	}
	if witnesses[0] > witnesses[1] {
		witnesses[0], witnesses[1] = witnesses[1], witnesses[0]
	}
	return witnesses
}

func verifyExternalShellFirst(t *testing.T, service sequenceEndpoint, shell, member, actor string, token dppToken) {
	t.Helper()
	barrier := beginDPPFixtureBarrier(t, service.f)
	query, args, err := dialect.From("aas").Select("id").Where(goqu.C("auth_uuid").Eq(shell)).ForUpdate(exp.Wait).Prepared(true).ToSQL()
	require.NoError(t, err)
	var shellID int64
	require.NoError(t, barrier.QueryRowContext(t.Context(), query, args...).Scan(&shellID))
	result := dppChangeAsync(t, service.url+elementPatchPath(), `"ordered"`, dppHeaders(token, actor))
	waitForDPPDatabaseLock(t, service.f, service.f.old, sessionPID(t, barrier), result)
	memberTx := beginDPPFixtureBarrier(t, service.f)
	query, args, err = dialect.From("submodel").Select("id").Where(goqu.C("auth_uuid").Eq(member)).ForUpdate(exp.NoWait).Prepared(true).ToSQL()
	require.NoError(t, err)
	var memberID int64
	require.NoError(t, memberTx.QueryRowContext(t.Context(), query, args...).Scan(&memberID))
	require.NoError(t, memberTx.Rollback())
	require.NoError(t, barrier.Commit())
	written := <-result
	require.Equal(t, http.StatusOK, written.Status, string(written.Body))
	require.JSONEq(t, `"ordered"`, string(written.Body))
}

func revokeExternalElementWitness(t *testing.T, service sequenceEndpoint, scope *sql.DB, shell, member, actor, body string, token dppToken) testenv.HTTPResult {
	t.Helper()
	observed := testenv.DoHTTP(t, http.MethodGet, service.url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	headers := dppHeaders(token, actor)
	headers["If-Match"] = observed.Header.Get("ETag")
	require.NotEmpty(t, headers["If-Match"])
	tx, err := scope.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	removed, err := rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(shell, member))
	require.NoError(t, err)
	require.Len(t, removed, 1)
	result := dppChangeAsync(t, service.url+elementPatchPath(), body, headers)
	waitForDPPDatabaseLock(t, service.f, service.f.old, sessionPID(t, tx), result)
	require.NoError(t, tx.Commit())
	return <-result
}
