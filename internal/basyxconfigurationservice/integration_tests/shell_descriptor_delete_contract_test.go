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
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const rootDeleteID = "urn:fixture:delete-root-descriptor:target"
const rootDeleteObserver = "descriptorDeleteObserver"

func rootDescriptorDeleteRules() []map[string]any {
	deleteRule := func(actor, expectedName string) map[string]any {
		rule := elementReadTestRule(actor, "/shell-descriptors/*")
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{"DELETE"}
		if expectedName != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aasdesc#idShort", expectedName)}}
		}
		return rule
	}
	return []map[string]any{
		elementReadTestRule(rootDeleteObserver, "/shell-descriptors/*"),
		deleteRule("wrongDescriptor", "UnrelatedOwner"), deleteRule("matchingDescriptor", "Authorized"),
		deleteRule("independentDescriptor", "UnrelatedOwner"), deleteRule("independentDescriptor", ""),
	}
}

func TestRootShellDescriptorDeleteOrdinaryServices(t *testing.T) {
	t.Parallel()
	issuer, issue := recorderTestIdentity(t)
	rules := rootDescriptorDeleteRules()
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	for _, part := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(part, func(t *testing.T) {
			legacy, protected := newFixture(t), newFixture(t)
			guarded := embeddedMutationEnvironment(t, protected, issuer, "root-shell-descriptor-delete", rules)
			pinned := append(append([]string{}, guarded...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "REBAC_ENABLED=false",
				"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
			for _, arm := range []struct {
				name string
				f    *scopeFixture
				env  []string
			}{{"legacy", legacy, pinned}, {"guarded", protected, guarded}} {
				t.Run(arm.name, func(t *testing.T) {
					integrated := part != "aasregistryservice"
					fixture := seedRootDescriptorDelete(t, arm.f, rootDeleteID, integrated)
					peer := seedRootDescriptorDelete(t, arm.f, rootDeleteID+":retained", integrated)
					api := environmentReadClient{base: startPolicyService(t, processBinary(t, part), append(arm.env, "GENERAL_DISCOVERYINTEGRATION="+strconv.FormatBool(integrated))), issue: issue}
					verifyRootDescriptorDeleteHTTP(t, api, rootDeleteID)
					verifyRootDescriptorDeleteStorage(t, arm.f, rootDeleteID, fixture, integrated)
					verifyRetainedDescriptorGraph(t, arm.f, peer)
				})
			}
		})
	}
}

type rootDescriptorDeleteState struct {
	root, discovery            rootDescriptorIdentity
	child                      int64
	rootRevision, linkRevision int64
}

func seedRootDescriptorDelete(t *testing.T, f *scopeFixture, id string, integrated bool) rootDescriptorDeleteState {
	t.Helper()
	var input model.AssetAdministrationShellDescriptor
	require.NoError(t, input.UnmarshalJSON([]byte(shellPointDocument)))
	input.Id, input.IdShort = id, "Authorized"
	cfg := common.Config{General: common.GeneralConfig{DiscoveryIntegration: integrated}}
	ctx := common.ContextWithConfig(t.Context(), &cfg)
	err := insertShellDescriptorFixture(ctx, f.db, input)
	require.NoError(t, err)
	root := readRootDescriptorIdentity(t, f, id)
	result := rootDescriptorDeleteState{root: root, rootRevision: descriptorDeleteRevision(t, f, "aasDescriptor", id)}
	child := dialect.From("submodel_descriptor").Select("descriptor_id").Where(goqu.C("aas_descriptor_id").Eq(root.id)).Order(goqu.C("position").Asc()).Limit(1)
	require.NoError(t, readRow(t, f.db, child, &result.child))
	if integrated {
		result.discovery = readRootDiscoveryIdentity(t, f, id)
		result.linkRevision = descriptorDeleteRevision(t, f, "discoveryEntry", id)
		execDiscoveryDeleteFixture(t, f.db, dialect.Insert("specific_asset_id").Rows(goqu.Record{
			"aasref": result.discovery.id, "position": 100, "name": "standalone", "value": "retained",
		}))
	}
	return result
}

func verifyRootDescriptorDeleteHTTP(t *testing.T, api environmentReadClient, id string) {
	t.Helper()
	path := ownedMatchRoute(id)
	before := api.request(t, rootDeleteObserver, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	validator := before.Header.Get("ETag")
	require.NotEmpty(t, validator)
	hidden := api.request(t, "wrongDescriptor", http.MethodDelete, path, nil, "")
	missing := api.request(t, "wrongDescriptor", http.MethodDelete, ownedMatchRoute(id+":missing"), nil, "")
	require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	require.Contains(t, string(hidden.Body), "AAS Descriptor not found")
	require.Empty(t, hidden.Header.Get("ETag"))
	require.Empty(t, missing.Header.Get("ETag"))
	require.Equal(t, rootDescriptorErrorMessages(t, hidden.Body), rootDescriptorErrorMessages(t, missing.Body))
	notAuthorized := api.request(t, "outsider", http.MethodDelete, path, nil, "")
	require.Equal(t, http.StatusForbidden, notAuthorized.Status, string(notAuthorized.Body))
	stale := api.request(t, "matchingDescriptor", http.MethodDelete, path, nil, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	seen := api.request(t, rootDeleteObserver, http.MethodGet, path, nil, validator)
	require.Equal(t, http.StatusNotModified, seen.Status, string(seen.Body))
	removed := api.request(t, "independentDescriptor", http.MethodDelete, path, nil, validator)
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	require.Empty(t, removed.Body)
	require.Empty(t, removed.Header.Get("ETag"))
	require.Equal(t, http.StatusNotFound, api.request(t, rootDeleteObserver, http.MethodGet, path, nil, "").Status)
}

func rootDescriptorErrorMessages(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var response struct {
		Messages []map[string]any `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	require.NotEmpty(t, response.Messages)
	for _, message := range response.Messages {
		delete(message, "timestamp")
	}
	return response.Messages
}

func descriptorDeleteRevision(t *testing.T, f *scopeFixture, kind, id string) int64 {
	t.Helper()
	var revision int64
	q := dialect.From("resource_revision").Select("revision").Where(goqu.C("kind").Eq(kind), goqu.C("identifier").Eq(id))
	require.NoError(t, readRow(t, f.db, q, &revision))
	return revision
}

func verifyRootDescriptorDeleteStorage(t *testing.T, f *scopeFixture, id string, state rootDescriptorDeleteState, integrated bool) {
	t.Helper()
	var found int
	q := dialect.From("descriptor").Select(goqu.COUNT("*")).Where(goqu.C("id").In(state.root.id, state.child))
	require.NoError(t, readRow(t, f.db, q, &found))
	require.Zero(t, found)
	require.Equal(t, state.rootRevision, descriptorDeleteRevision(t, f, "aasDescriptor", id))
	if integrated {
		require.Equal(t, state.discovery, readRootDiscoveryIdentity(t, f, id))
		require.Greater(t, descriptorDeleteRevision(t, f, "discoveryEntry", id), state.linkRevision)
		standalone := dialect.From("specific_asset_id").Select("value").Where(goqu.C("aasref").Eq(state.discovery.id))
		var value string
		require.NoError(t, readRow(t, f.db, standalone, &value))
		require.Equal(t, "retained", value)
		assertIntegratedDescriptorLinks(t, f, state.root.id, state.discovery.id, 0)
	}
}

func verifyRetainedDescriptorGraph(t *testing.T, f *scopeFixture, state rootDescriptorDeleteState) {
	t.Helper()
	q := dialect.From("descriptor").Select(goqu.COUNT("*")).Where(goqu.C("id").In(state.root.id, state.child))
	var found int
	require.NoError(t, readRow(t, f.db, q, &found))
	require.Equal(t, 2, found)
}

func TestRootShellDescriptorDeleteCleansAllScopes(t *testing.T) {
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := embeddedMutationEnvironment(t, f, issuer, "root-shell-descriptor-delete-scope", rootDescriptorDeleteRules())
	state := seedRootDescriptorDelete(t, f, rootDeleteID, true)
	sourceID := rootDeleteID + ":source"
	storeShellReferenceFixture(t, f, sourceID, "SourceShell")
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	scopes := []*sql.DB{alpha, beta}
	sourceGrant := linkedResourceGrant(t, f, rebac.TypeAAS, sourceID, issuer, "sourceOwner")
	sourceGrant.Relation = rebac.RelationOwner
	seedDescriptorDeletionScope(t, scopes, state, sourceGrant, issuer)
	include := slices.Concat(env, []string{"GENERAL_DISCOVERYINTEGRATION=true"})
	api := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), include), issue: issue}
	path := ownedMatchRoute(rootDeleteID)
	for _, actor := range []string{"peerOwner", "descriptorViewer"} {
		res := api.request(t, actor, http.MethodDelete, path, nil, "")
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	heads := []string{seedScopedDeleteAudit(t, f, alpha).HeadHash, seedScopedDeleteAudit(t, f, beta).HeadHash}
	removed := api.request(t, "sourceOwner", http.MethodDelete, path, nil, "")
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	verifyRootDescriptorDeleteStorage(t, f, rootDeleteID, state, true)
	verifyDescriptorDeletionScopes(t, scopes, heads, state)
	q := dialect.From("aas").Select(goqu.COUNT("*")).Where(goqu.C("aas_id").Eq(sourceID))
	var remaining int
	require.NoError(t, readRow(t, f.db, q, &remaining))
	require.Equal(t, 1, remaining)
}

func seedDescriptorDeletionScope(t *testing.T, scopes []*sql.DB, state rootDescriptorDeleteState, source rebac.Grant, issuer string) {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeAASDescriptor, state.root.uuid)
	require.True(t, insertGrant(t, scopes[0], source))
	for index, scope := range scopes {
		g := grant(key)
		g.SubjectIssuer, g.SubjectName, g.Relation = issuer, "descriptorViewer", rebac.RelationViewer
		if index == 1 {
			g.SubjectName, g.Relation = "peerOwner", rebac.RelationOwner
		}
		g.SubjectKey = rebac.UserKey(issuer, g.SubjectName)
		require.True(t, insertGrant(t, scope, g))
		hash := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", key, index)))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_invitation").Rows(goqu.Record{
			"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": key, "object_type": g.ObjectType,
			"object_uuid": g.ObjectUUID, "relation": "viewer", "expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": "descriptor-delete-fixture",
		}))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": key, "revision": 17}))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_derivation").Rows(
			goqu.Record{"object_uuid": state.root.uuid, "object_type": rebac.TypeAASDescriptor, "source_uuid": source.ObjectUUID, "source_type": rebac.TypeAAS},
			goqu.Record{"object_uuid": state.discovery.uuid, "object_type": rebac.TypeAssetLinks, "source_uuid": state.root.uuid, "source_type": rebac.TypeAASDescriptor},
		))
	}
}

func verifyDescriptorDeletionScopes(t *testing.T, scopes []*sql.DB, heads []string, state rootDescriptorDeleteState) {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeAASDescriptor, state.root.uuid)
	for index, scope := range scopes {
		for _, table := range []string{"rebac_grant", "rebac_invitation", "rebac_object_revision"} {
			var remaining int
			query := dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(key))
			require.NoError(t, readRow(t, scope, query, &remaining))
			require.Zero(t, remaining, table)
		}
		var derivations int
		query := dialect.From("rebac_derivation").Select(goqu.COUNT("*")).Where(goqu.Or(goqu.C("object_uuid").Eq(state.root.uuid), goqu.C("source_uuid").Eq(state.root.uuid)))
		require.NoError(t, readRow(t, scope, query, &derivations))
		require.Zero(t, derivations)
		verified, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, heads[index])
		require.NoError(t, err)
		require.True(t, verified.Valid)
		require.Equal(t, heads[index], verified.HeadHash)
	}
}
