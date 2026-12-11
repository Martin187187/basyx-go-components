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
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func globalDescriptorDeleteRules() []map[string]any {
	const path = globalDescriptorCollection + "/*"
	creator := elementReadTestRule("globalDeleteFixture", globalDescriptorCollection)
	creator["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	deleter := elementReadTestRule("globalDeleteAll", path)
	deleter["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	byName := elementReadTestRule("globalDeleteNamed", path)
	byName["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
	byName["FORMULA"] = map[string]any{"$and": []any{byName["FORMULA"], queryFieldEquals("$smdesc#idShort", "Removable")}}
	return []map[string]any{creator, deleter, byName, elementReadTestRule("observer", path),
		elementReadTestRule("globalDeleteNamed", path, "$smdesc#idShort")}
}

func TestGlobalSubmodelDescriptorDeleteThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := append(embeddedMutationEnvironment(t, f, issuer, "global-descriptor-delete", globalDescriptorDeleteRules()),
		"SERVER_CONTEXTPATH="+globalDescriptorContext)
	scopes := []*sql.DB{f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")}
	for _, scope := range scopes {
		seedScopedDeleteAudit(t, f, scope)
	}
	for _, part := range []string{"submodelregistryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			caseID := "urn:fixture:global-descriptor-delete:" + part
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), env, globalDescriptorContext), issue: issue}
			verifyGlobalDescriptorDeleteParity(t, f, client, caseID)
			verifyGlobalWhitespaceDelete(t, f, client)
			verifyGlobalDescriptorDeleteRelationships(t, f, client, caseID+":scope", issuer, scopes)
		})
	}
}

func TestOrdinaryGlobalSubmodelDescriptorDeleteThroughServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	dir := t.TempDir()
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": globalDescriptorDeleteRules()}})
	require.NoError(t, err)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + f.url.String(), "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "BASYX_HISTORY_MODE=off",
		"ABAC_POLICY_SCOPE=global-descriptor-delete", "ABAC_POLICY_FILE_IMPORT=always", "SERVER_CONTEXTPATH=" + globalDescriptorContext,
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	for _, part := range []string{"submodelregistryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			caseID := "urn:fixture:global-descriptor-delete:" + part
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), env, globalDescriptorContext), issue: issue}
			verifyGlobalDescriptorDeleteParity(t, f, client, caseID)
			verifyGlobalWhitespaceDelete(t, f, client)
		})
	}
}

func requireGlobalDescriptorDeleteStatus(t *testing.T, status int, result testenv.HTTPResult) {
	t.Helper()
	require.Equal(t, status, result.Status, string(result.Body))
	require.Empty(t, result.Header.Get("ETag"))
	require.Empty(t, result.Header.Get("Location"))
	if status == http.StatusNoContent {
		require.Empty(t, result.Body)
	}
}

func verifyGlobalDescriptorDeleteParity(t *testing.T, f *scopeFixture, api environmentReadClient, prefix string) {
	t.Helper()
	const named = "globalDeleteNamed"
	id := prefix + ":by-rule"
	parent := id + ":inline"
	inline := seedInlineGlobalDescriptor(t, f, id, parent)
	verifyGlobalDescriptorCreated(t, f, api, "globalDeleteFixture", id, "Removable", "")
	verifyGlobalDescriptorCreated(t, f, api, "globalDeleteFixture", prefix+":kept", "Retained", "")
	before := api.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	state := globalDescriptorState(t, f, id)

	hidden := api.request(t, named, http.MethodDelete, globalDescriptorPutPath(prefix+":kept"), nil, `"old"`)
	missing := api.request(t, named, http.MethodDelete, globalDescriptorPutPath(prefix+":missing"), nil, `"old"`)
	requireGlobalDescriptorDeleteStatus(t, http.StatusNotFound, hidden)
	requireGlobalDescriptorDeleteStatus(t, http.StatusNotFound, missing)
	require.Equal(t, globalDescriptorErrorMessages(t, hidden.Body), globalDescriptorErrorMessages(t, missing.Body))
	require.Equal(t, int64(1), globalDescriptorState(t, f, prefix+":kept").rows)
	readOnly := api.request(t, "observer", http.MethodDelete, globalDescriptorPutPath(id), nil, "")
	requireGlobalDescriptorDeleteStatus(t, http.StatusForbidden, readOnly)
	stale := api.request(t, named, http.MethodDelete, globalDescriptorPutPath(id), nil, `"old"`)
	requireGlobalDescriptorDeleteStatus(t, http.StatusPreconditionFailed, stale)
	require.Equal(t, state, globalDescriptorState(t, f, id))
	masked := api.request(t, named, http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusNotFound, masked.Status, string(masked.Body))
	require.Empty(t, masked.Header.Get("ETag"))
	deleted := api.request(t, named, http.MethodDelete, globalDescriptorPutPath(id), nil, tag)
	requireGlobalDescriptorDeleteStatus(t, http.StatusNoContent, deleted)
	assertGlobalDescriptorRemoved(t, f, id, state)
	require.Equal(t, inline, embeddedCreateStoredState(t, f, parent, id))
	gone := api.request(t, "globalDeleteAll", http.MethodDelete, globalDescriptorPutPath(id), nil, "")
	requireGlobalDescriptorDeleteStatus(t, http.StatusNotFound, gone)
}

func verifyGlobalWhitespaceDelete(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	const id = "  "
	created := postGlobalDescriptor(t, api, "globalDeleteFixture", id, "Whitespace", "", "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	before := globalDescriptorState(t, f, id)
	require.EqualValues(t, 1, before.rows)
	deleted := api.request(t, "globalDeleteAll", http.MethodDelete, globalDescriptorPutPath(id), nil, "*")
	requireGlobalDescriptorDeleteStatus(t, http.StatusNoContent, deleted)
	assertGlobalDescriptorRemoved(t, f, id, before)
}

func assertGlobalDescriptorRemoved(t *testing.T, f *scopeFixture, id string, before embeddedCreateState) {
	t.Helper()
	state := globalDescriptorState(t, f, id)
	require.Zero(t, state.rows)
	require.Equal(t, before.revision, state.revision)
	var physical int
	q := dialect.From("descriptor").Select(goqu.COUNT("*")).Where(goqu.C("id").Eq(before.physicalID))
	require.NoError(t, readRow(t, f.db, q, &physical))
	require.Zero(t, physical)
}

func seedGlobalDescriptorDeleteScopes(t *testing.T, f *scopeFixture, id, issuer, uid string, scopes []*sql.DB) {
	t.Helper()
	sourceID := id + ":submodel"
	storeMetadataFixture(t, f, types.NewSubmodel(sourceID))
	source := linkedResourceGrant(t, f, rebac.TypeSubmodel, sourceID, issuer, "derivedGlobalDeleteOwner")
	source.Relation = rebac.RelationOwner
	require.True(t, insertGrant(t, scopes[0], source))
	obj := rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid)
	for i, scope := range scopes {
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": obj, "revision": 9}).OnConflict(goqu.DoNothing()))
		fingerprint := sha256.Sum256([]byte(obj + ":invitation"))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_invitation").Rows(goqu.Record{
			"id": goqu.Func("gen_random_uuid"), "token_hash": fingerprint[:], "object_key": obj, "object_type": rebac.TypeSubmodelDescriptor,
			"object_uuid": uid, "relation": "viewer", "expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "descriptor-delete-fixture",
		}))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_derivation").Rows(goqu.Record{
			"object_uuid": uid, "object_type": rebac.TypeSubmodelDescriptor, "source_uuid": source.ObjectUUID, "source_type": rebac.TypeSubmodel,
		}))
		if i == 0 {
			embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeSubmodelDescriptor, uid, "directGlobalDeleteOwner", "owner")
		} else {
			embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeSubmodelDescriptor, uid, "peerGlobalDeleteOwner", "owner")
		}
	}
}

func verifyGlobalDescriptorDeleteRelationships(t *testing.T, f *scopeFixture, api environmentReadClient, id, issuer string, scopes []*sql.DB) {
	t.Helper()
	parent := id + ":inline"
	inline := seedInlineGlobalDescriptor(t, f, id, parent)
	var inlineUID string
	q := dialect.From("descriptor").Select("auth_uuid").Where(goqu.C("id").Eq(inline.physicalID))
	require.NoError(t, readRow(t, f.db, q, &inlineUID))
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeSubmodelDescriptor, inlineUID, "embeddedRetained", "viewer")
	verifyGlobalDescriptorCreated(t, f, api, "globalDeleteFixture", id, "Related", "")
	before := globalDescriptorState(t, f, id)
	uid := globalPutUUID(t, f, id)
	seedGlobalDescriptorDeleteScopes(t, f, id, issuer, uid, scopes)
	heads := make([]rebac.AuditVerification, len(scopes))
	for index, scope := range scopes {
		current, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, "")
		require.NoError(t, err)
		require.True(t, current.Valid && current.Complete, "%+v", current)
		heads[index] = current
	}
	path := globalDescriptorPutPath(id)
	peer := api.request(t, "peerGlobalDeleteOwner", http.MethodDelete, path, nil, "")
	requireGlobalDescriptorDeleteStatus(t, http.StatusForbidden, peer)
	derived := api.request(t, "derivedGlobalDeleteOwner", http.MethodDelete, path, nil, "")
	requireGlobalDescriptorDeleteStatus(t, http.StatusServiceUnavailable, derived)
	stale := api.request(t, "directGlobalDeleteOwner", http.MethodDelete, path, nil, `"old"`)
	requireGlobalDescriptorDeleteStatus(t, http.StatusPreconditionFailed, stale)
	require.Equal(t, before, globalDescriptorState(t, f, id))
	assertGlobalDescriptorDeleteScope(t, scopes, heads, uid, false, false)

	deleted := api.request(t, "directGlobalDeleteOwner", http.MethodDelete, path, nil, "*")
	requireGlobalDescriptorDeleteStatus(t, http.StatusNoContent, deleted)
	assertGlobalDescriptorRemoved(t, f, id, before)
	assertGlobalDescriptorDeleteScope(t, scopes, heads, uid, true, false)
	require.Equal(t, inline, embeddedCreateStoredState(t, f, parent, id))
	var survivor int
	retained := dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(rebac.ResourceKey(rebac.TypeSubmodelDescriptor, inlineUID)))
	require.NoError(t, readRow(t, scopes[0], retained, &survivor))
	require.Equal(t, 1, survivor)
	recreated := postGlobalDescriptor(t, api, "globalDeleteFixture", id, "Recreated", "", "")
	require.Equal(t, http.StatusCreated, recreated.Status, string(recreated.Body))
	require.NotEmpty(t, recreated.Header.Get("ETag"))
	require.NotEqual(t, uid, globalPutUUID(t, f, id))
	require.Greater(t, globalDescriptorState(t, f, id).revision, before.revision)
	assertGlobalDescriptorDeleteScope(t, scopes, heads, uid, true, true)
}

func assertGlobalDescriptorDeleteScope(t *testing.T, scopes []*sql.DB, heads []rebac.AuditVerification, uid string, removed, recreated bool) {
	t.Helper()
	obj := rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid)
	for i, scope := range scopes {
		for table, predicate := range map[string]goqu.Ex{
			"rebac_grant": {"object_key": obj}, "rebac_invitation": {"object_key": obj}, "rebac_object_revision": {"object_key": obj},
			"rebac_derivation": {"object_uuid": uid, "object_type": rebac.TypeSubmodelDescriptor},
		} {
			var remaining int
			require.NoError(t, readRow(t, scope, dialect.From(table).Select(goqu.COUNT("*")).Where(predicate), &remaining))
			require.Equal(t, removed, remaining == 0, table)
		}
		if recreated && i == 0 {
			verifyGlobalDescriptorAuditExtension(t, scope, heads[i])
			continue
		}
		verified, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, heads[i].HeadHash)
		require.NoError(t, err)
		require.Equal(t, heads[i], verified)
	}
}

func verifyGlobalDescriptorAuditExtension(t *testing.T, scope *sql.DB, previous rebac.AuditVerification) {
	t.Helper()
	var oldHash string
	require.NoError(t, readRow(t, scope, dialect.From("rebac_audit_event").Select("event_hash").
		Where(goqu.C("id").Eq(previous.LastID)), &oldHash))
	require.Equal(t, previous.HeadHash, oldHash)
	current, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, "")
	require.NoError(t, err)
	require.True(t, current.Valid && current.Complete, "%+v", current)
	require.GreaterOrEqual(t, current.Checked, previous.Checked)
}
