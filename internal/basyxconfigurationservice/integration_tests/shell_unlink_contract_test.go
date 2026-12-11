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
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func shellUnlinkRules() []any {
	const route = "/shells/*/submodel-refs/*"
	policy := elementReadTestRule("unlinkAuthor", route, "$aas#submodels[]")
	policy["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	policy["FORMULA"] = map[string]any{"$and": []any{policy["FORMULA"], queryFieldEquals("$aas#idShort", "Allowed")}}
	plain := elementReadTestRule("unlinkMissing", route)
	plain["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	return []any{policy, plain, appendFixturePolicy()}
}

func TestProtectedShellReferenceUnlink(t *testing.T) {
	t.Parallel()
	f, home, issuer, repo, env, _ := directCreateProcesses(t, "aasrepositoryservice", shellUnlinkRules())
	peer := f.service(t, f.beta, "beta")
	verifyUnlinkCapabilities(t, f)
	checkShellUnlink(t, f, home, peer, issuer, repo, env, env)
	checkShellUnlink(t, f, home, peer, issuer, env, repo, env)
	verifyConcurrentShellUnlinks(t, f, home, peer, issuer, repo, env)
	verifyCompanionUnlink(t, f, home, peer, issuer, repo)
}

func verifyCompanionUnlink(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer string, api environmentReadClient) {
	t.Helper()
	const companion = "urn:unlink:first"
	primary := seedUnlinkFixture(t, f, home, peer, issuer, "multi-resource", true)
	storeMetadataFixture(t, f, types.NewSubmodel(companion))
	other := primary
	other.target = companion
	independent := linkedResourceGrant(t, f, rebac.TypeSubmodel, companion, issuer, "unlinkCompanionIndependent")
	viewer := linkedResourceGrant(t, f, rebac.TypeAAS, primary.shell, issuer, "unlinkCompanionViewer")
	other.smUUID, other.viewer = independent.ObjectUUID, viewer.SubjectKey
	for _, db := range []*sql.DB{home, peer} {
		other.seedAccess(t, db, independent, viewer)
	}
	homeBefore, peerBefore := other.access(t, home), other.access(t, peer)
	res := api.request(t, "unlinkAuthor", http.MethodDelete, primary.path(primary.target), nil, "")
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	primary.verifyMembership(t, true)
	primary.verifyPeerInherited(t, true)
	other.verifyMembership(t, false)
	other.verifyPeerInherited(t, false)
	verifyCompanionApproval(t, homeBefore, other.access(t, home), 2)
	verifyCompanionApproval(t, peerBefore, other.access(t, peer), 1)
}

func verifyCompanionApproval(t *testing.T, before, after unlinkAccessState, auditEvents int) {
	t.Helper()
	require.Empty(t, after.access.links)
	require.Equal(t, before.access.grants, after.access.grants)
	require.Equal(t, before.revision+1, after.revision)
	require.EqualValues(t, int(before.audit.Checked)+auditEvents, after.audit.Checked)
}

func verifyUnlinkCapabilities(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, role := range []string{f.reader, f.protected, f.old} {
		for _, signature := range []string{"delete_shell_reference(boolean)", "shell_reference_delete_admission()"} {
			var granted bool
			q := dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement."+signature, "EXECUTE"))
			require.NoError(t, readRow(t, f.db, q, &granted))
			require.Equal(t, role == f.old, granted)
		}
	}
}

func TestOrdinaryShellReferenceUnlink(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": shellUnlinkRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	options := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=true", "GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	repo := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasrepositoryservice"), append(options, "ABAC_POLICY_SCOPE=unlink-alpha")), issue: issue}
	env := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), append(options, "ABAC_POLICY_SCOPE=unlink-beta")), issue: issue}
	checkShellUnlink(t, f, f.db, nil, issuer, repo, env, env)
	checkShellUnlink(t, f, f.db, nil, issuer, env, repo, env)
}

type unlinkFixture struct {
	f                 *scopeFixture
	home, peer        *sql.DB
	shell, target     string
	shellUUID, smUUID string
	viewer            string
}

func seedUnlinkFixture(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer, suffix string, duplicate bool) unlinkFixture {
	t.Helper()
	u := unlinkFixture{f: f, home: home, peer: peer, shell: "urn:unlink:shell:" + suffix, target: "urn:unlink:model:" + suffix}
	storeMetadataFixture(t, f, types.NewSubmodel(u.target))
	decoy := unlinkFixtureRef("urn:unlink:near", u.target+"-extra")
	refs := []types.IReference{decoy, unlinkFixtureRef("urn:unlink:first", u.target)}
	if duplicate {
		refs = append(refs, unlinkFixtureRef("urn:unlink:second", u.target))
	}
	seedAppendShell(t, f, u.shell, "Allowed", refs)
	u.shellUUID = shellCreateUUID(t, f, u.shell)
	sm := linkedResourceGrant(t, f, rebac.TypeSubmodel, u.target, issuer, "unlinkIndependent")
	u.smUUID = sm.ObjectUUID
	editor := linkedResourceGrant(t, f, rebac.TypeAAS, u.shell, issuer, "unlinkEditor")
	editor.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, home, editor))
	viewer := linkedResourceGrant(t, f, rebac.TypeAAS, u.shell, issuer, "unlinkObserver")
	u.viewer = viewer.SubjectKey
	u.seedAccess(t, home, sm, viewer)
	if peer != nil {
		u.seedAccess(t, peer, sm, viewer)
	}
	return u
}

func unlinkFixtureRef(prefix, target string) types.IReference {
	return types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{
		types.NewKey(types.KeyTypesGlobalReference, prefix), types.NewKey(types.KeyTypesGlobalReference, target),
	})
}

func (u unlinkFixture) seedAccess(t *testing.T, db *sql.DB, independent, viewer rebac.Grant) {
	t.Helper()
	require.True(t, insertGrant(t, db, independent))
	require.True(t, insertGrant(t, db, viewer))
	shellFixtureApproval(t, db, u.smUUID, u.shellUUID, true)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = rebac.LockObjectRevision(t.Context(), tx, independent.ObjectKey)
	require.NoError(t, err)
	_, err = rebac.BumpObjectRevision(t.Context(), tx, independent.ObjectKey)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

func checkShellUnlink(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer string, writer, other, environment environmentReadClient) {
	t.Helper()
	for _, scenario := range []struct {
		name      string
		duplicate bool
	}{{"duplicate", true}, {"last", false}} {
		t.Run(scenario.name, func(t *testing.T) {
			u := seedUnlinkFixture(t, f, home, peer, issuer, t.Name(), scenario.duplicate)
			u.verifyFailures(t, writer, issuer)
			u.verifyHomeRead(t, environment, "unlinkObserver", http.StatusOK)
			u.verifyRemoval(t, writer, other, scenario.duplicate)
			u.verifyHomeRead(t, environment, "unlinkObserver", http.StatusForbidden)
			u.verifyHomeRead(t, environment, "unlinkIndependent", http.StatusOK)
		})
	}
}

func (u unlinkFixture) verifyHomeRead(t *testing.T, api environmentReadClient, actor string, status int) {
	t.Helper()
	result := api.request(t, actor, http.MethodGet, "/submodels/"+common.EncodeString(u.target)+"/$reference", nil, "")
	require.Equal(t, status, result.Status, string(result.Body))
}

func (u unlinkFixture) path(target string) string {
	return "/shells/" + common.EncodeString(u.shell) + "/submodel-refs/" + common.EncodeString(target)
}

func (u unlinkFixture) verifyFailures(t *testing.T, api environmentReadClient, issuer string) {
	t.Helper()
	before := snapshotAppendState(t, u.f, u.shell)
	home := u.access(t, u.home)
	for _, tc := range []struct {
		actor, path, precondition string
		status                    int
	}{
		{"unlinkAuthor", u.path(u.target), `"stale"`, 412},
		{"unlinkAuthor", u.path(u.target + "-missing"), `"stale"`, 404},
		{"unlinkMissing", "/shells/" + common.EncodeString("urn:unlink:missing") + "/submodel-refs/" + common.EncodeString(u.target), "", 404},
		{"unlinkIndependent", u.path(u.target), "", 403},
		{"unlinkAuthor", u.path(u.target) + "=invalid", "", 400},
	} {
		r := api.request(t, tc.actor, http.MethodDelete, tc.path, nil, tc.precondition)
		require.Equal(t, tc.status, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("ETag"))
	}
	none := testenv.DoHTTP(t, http.MethodDelete, api.base+u.path(u.target), nil, map[string]string{
		"Authorization": "Bearer " + api.issue("unlinkAuthor", "environment-read", time.Now().Add(time.Hour)), "If-None-Match": "*",
	})
	require.Equal(t, http.StatusPreconditionFailed, none.Status, string(none.Body))
	unauthorized := linkedResourceGrant(t, u.f, rebac.TypeAAS, u.shell, issuer, "unlinkShellViewer")
	require.True(t, insertGrant(t, u.home, unauthorized))
	require.Equal(t, http.StatusForbidden, api.request(t, "unlinkShellViewer", http.MethodDelete, u.path(u.target), nil, "").Status)
	require.Equal(t, before, snapshotAppendState(t, u.f, u.shell))
	require.Equal(t, home, u.access(t, u.home))
}

type unlinkAccessState struct {
	access   shellTargetAccess
	revision int64
	audit    rebac.AuditVerification
}

func (u unlinkFixture) access(t *testing.T, db *sql.DB) unlinkAccessState {
	t.Helper()
	obj := rebac.ResourceKey(rebac.TypeSubmodel, u.smUUID)
	var revision int64
	q := dialect.From("rebac_object_revision").Select("revision").Where(goqu.C("object_key").Eq(obj))
	require.NoError(t, readRow(t, db, q, &revision))
	state := unlinkAccessState{access: snapshotShellTarget(t, db, u.smUUID), revision: revision}
	if u.peer != nil {
		var err error
		state.audit, err = rebac.VerifyAuditTrail(t.Context(), db, nil, "")
		require.NoError(t, err)
		require.True(t, state.audit.Valid, state.audit.Reason)
	}
	return state
}

func (u unlinkFixture) verifyRemoval(t *testing.T, writer, other environmentReadClient, duplicate bool) {
	t.Helper()
	initial := snapshotAppendState(t, u.f, u.shell)
	home := u.access(t, u.home)
	var beforePeer unlinkAccessState
	if u.peer != nil {
		beforePeer = u.access(t, u.peer)
		u.verifyPeerInherited(t, true)
	}
	validator := conditional.ConcurrencyETag(conditional.Ref(conditional.KindAAS, u.shell), initial.revision.Int64)
	actor := "unlinkAuthor"
	if duplicate {
		actor = "unlinkEditor"
	} else {
		validator = ""
	}
	res := writer.request(t, actor, http.MethodDelete, u.path(u.target), nil, validator)
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	require.Empty(t, res.Body)
	require.Empty(t, res.Header.Get("ETag"))
	state := snapshotAppendState(t, u.f, u.shell)
	require.Equal(t, initial.heads-1, state.heads)
	require.Equal(t, initial.keys-2, state.keys)
	require.Equal(t, initial.payloads-1, state.payloads)
	require.Equal(t, initial.references[0], state.references[0])
	require.True(t, state.revision.Valid)
	require.Greater(t, state.revision.Int64, initial.revision.Int64)
	current := u.access(t, u.home)
	require.Empty(t, current.access.links)
	require.Equal(t, home.access.grants, current.access.grants)
	require.Equal(t, home.revision+1, current.revision)
	u.verifyMembership(t, duplicate)
	if u.peer != nil {
		u.verifyAuditRevocation(t, u.home, home.audit, current.audit, "")
		beforePeer = u.verifyPeerRemoval(t, duplicate, beforePeer)
	}
	if !duplicate {
		u.verifyReAdd(t, other, current, beforePeer)
	}
}

func (u unlinkFixture) verifyMembership(t *testing.T, present bool) {
	t.Helper()
	actual, err := rebac.SubmodelReferenced(t.Context(), u.f.db, u.shellUUID, u.smUUID)
	require.NoError(t, err)
	require.Equal(t, present, actual)
}

func (u unlinkFixture) verifyPeerRemoval(t *testing.T, duplicate bool, before unlinkAccessState) unlinkAccessState {
	t.Helper()
	after := u.access(t, u.peer)
	if duplicate {
		require.Equal(t, before, after)
		u.verifyPeerInherited(t, true)
		return after
	}
	require.Empty(t, after.access.links)
	require.Equal(t, before.access.grants, after.access.grants)
	require.Equal(t, before.revision+1, after.revision)
	u.verifyAuditRevocation(t, u.peer, before.audit, after.audit, "system")
	u.verifyPeerInherited(t, false)
	return after
}

func (u unlinkFixture) verifyAuditRevocation(t *testing.T, db *sql.DB, before, after rebac.AuditVerification, actor string) {
	t.Helper()
	require.Equal(t, before.Checked+1, after.Checked)
	events, err := rebac.ListAuditEvents(t.Context(), db, rebac.AuditQuery{Limit: 1})
	require.NoError(t, err)
	require.Len(t, events.Events, 1)
	event := events.Events[0]
	require.Equal(t, before.HeadHash, event.PreviousHash)
	require.Equal(t, after.HeadHash, event.Hash)
	require.Equal(t, rebac.AuditInheritanceChanged, event.Type)
	require.Equal(t, rebac.ResourceKey(rebac.TypeSubmodel, u.smUUID), event.Object)
	if actor != "" {
		require.Equal(t, actor, event.Actor)
	}
	var details map[string]any
	require.NoError(t, json.Unmarshal(event.Details, &details))
	require.Equal(t, map[string]any{"reason": "reference_removed", "removedShell": u.shellUUID}, details)
}

func (u unlinkFixture) verifyPeerInherited(t *testing.T, expected bool) {
	t.Helper()
	scope := dialect.From("basyx_enforcement.relationship_scope").Select("schema_name").Where(goqu.C("scope_name").Eq("beta"))
	q := dialect.Select(goqu.Func("basyx_enforcement.property_grant", scope, goqu.L("ARRAY[?]::text[]", u.viewer), goqu.L("?::uuid", u.smUUID), nil, "READ"))
	var actual bool
	require.NoError(t, readRow(t, u.f.db, q, &actual))
	require.Equal(t, expected, actual)
}

func (u unlinkFixture) verifyReAdd(t *testing.T, api environmentReadClient, home, peer unlinkAccessState) {
	t.Helper()
	missing := api.request(t, "unlinkAuthor", http.MethodDelete, u.path(u.target), nil, "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	ref := createReference("ModelReference", referenceKey("Submodel", u.target))
	added := appendToShell(t, api, "appendAuthor", u.shell, ref, "", "")
	require.Equal(t, http.StatusCreated, added.Status, string(added.Body))
	require.Equal(t, home, u.access(t, u.home))
	u.verifyMembership(t, true)
	if u.peer != nil {
		require.Equal(t, peer, u.access(t, u.peer))
		u.verifyPeerInherited(t, false)
		shellFixtureApproval(t, u.peer, u.smUUID, u.shellUUID, true)
		u.verifyPeerInherited(t, true)
		require.Equal(t, home, u.access(t, u.home))
	}
}

func verifyConcurrentShellUnlinks(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer string, repo, env environmentReadClient) {
	t.Helper()
	first := seedUnlinkFixture(t, f, home, peer, issuer, "concurrent", false)
	second := first
	second.shell += ":companion"
	seedAppendShell(t, f, second.shell, "Allowed", []types.IReference{unlinkFixtureRef("urn:unlink:companion", first.target)})
	second.shellUUID = shellCreateUUID(t, f, second.shell)
	for _, db := range []*sql.DB{home, peer} {
		shellFixtureApproval(t, db, second.smUUID, second.shellUUID, true)
	}
	beforeHome, beforePeer := first.access(t, home), first.access(t, peer)
	start := make(chan struct{})
	results := make(chan testenv.HTTPResult, 2)
	patch := func(client environmentReadClient, path string) {
		<-start
		results <- client.request(t, "unlinkAuthor", http.MethodDelete, path, nil, "")
	}
	go patch(repo, first.path(first.target))
	go patch(env, second.path(second.target))
	close(start)
	for range 2 {
		select {
		case result := <-results:
			require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
		case <-time.After(30 * time.Second):
			t.Fatal("SHELL-UNLINK-CONCURRENT the two final unlinks did not finish")
		}
	}
	first.verifyMembership(t, false)
	second.verifyMembership(t, false)
	verifyConcurrentUnlinkScope(t, beforeHome, first.access(t, home))
	verifyConcurrentUnlinkScope(t, beforePeer, first.access(t, peer))
}

func verifyConcurrentUnlinkScope(t *testing.T, before, after unlinkAccessState) {
	t.Helper()
	require.Empty(t, after.access.links)
	require.Equal(t, before.access.grants, after.access.grants)
	require.Equal(t, before.revision+2, after.revision)
	require.Equal(t, before.audit.Checked+2, after.audit.Checked)
}
