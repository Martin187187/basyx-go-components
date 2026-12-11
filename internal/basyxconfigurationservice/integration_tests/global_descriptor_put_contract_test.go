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

func globalDescriptorPutRules() []map[string]any {
	const path = globalDescriptorCollection + "/*"
	writer := func(actor, label string, rights ...string) map[string]any {
		rule := elementReadTestRule(actor, path)
		rule["ACL"].(map[string]any)["RIGHTS"] = rights
		if label != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$smdesc#idShort", label)}}
		}
		return rule
	}
	return []map[string]any{
		elementReadTestRule("observer", path), elementReadTestRule("maskedPut", path, "$smdesc#idShort"),
		writer("writer", "", "CREATE", "UPDATE"), writer("maskedPut", "", "UPDATE"), writer("createOnly", "", "CREATE"),
		writer("named", "Authorized", "CREATE", "UPDATE"),
		writer("transition", "Before", "UPDATE"), writer("transition", "After", "UPDATE"),
	}
}

func TestGlobalSubmodelDescriptorPutThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := append(embeddedMutationEnvironment(t, f, issuer, "global-descriptor-put", globalDescriptorPutRules()),
		"SERVER_CONTEXTPATH="+globalDescriptorContext)
	grantGlobalDescriptorCreation(t, f, issuer, "alpha", "sameScopePutCreator")
	grantGlobalDescriptorCreation(t, f, issuer, "beta", "foreignPutCreator")
	for _, part := range []string{"submodelregistryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			caseID := "urn:fixture:global-descriptor-put:" + part
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), env, globalDescriptorContext), issue: issue}
			verifyGlobalPutLifecycle(t, f, client, caseID, true)
			verifyGlobalPutRules(t, f, client, caseID, true)
			verifyGlobalPutRelationships(t, f, client, caseID, issuer)
		})
	}
}

func TestOrdinaryGlobalSubmodelDescriptorPutThroughServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	dir := t.TempDir()
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": globalDescriptorPutRules()}})
	require.NoError(t, err)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + f.url.String(), "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "BASYX_HISTORY_MODE=off",
		"ABAC_POLICY_SCOPE=global-descriptor-put", "ABAC_POLICY_FILE_IMPORT=always", "SERVER_CONTEXTPATH=" + globalDescriptorContext,
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	for _, part := range []string{"submodelregistryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			caseID := "urn:fixture:global-descriptor-put:" + part
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), env, globalDescriptorContext), issue: issue}
			verifyGlobalPutLifecycle(t, f, client, caseID, false)
			verifyGlobalPutRules(t, f, client, caseID, false)
		})
	}
}

func globalDescriptorPutPath(id string) string {
	return globalDescriptorCollection + "/" + common.EncodeString(id)
}

func putGlobalDescriptor(t *testing.T, client environmentReadClient, actor, id string, body []byte, header, tag string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if header != "" {
		headers[header] = tag
	}
	return testenv.DoHTTP(t, http.MethodPut, client.base+globalDescriptorPutPath(id), body, headers)
}

func globalPutUUID(t *testing.T, f *scopeFixture, id string) string {
	t.Helper()
	query := dialect.From(goqu.T("submodel_descriptor").As("s")).
		Join(goqu.T("descriptor").As("d"), goqu.On(goqu.I("s.descriptor_id").Eq(goqu.I("d.id")))).
		Select(goqu.I("d.auth_uuid")).Where(goqu.I("s.id").Eq(id), goqu.I("s.aas_descriptor_id").IsNull())
	var uid string
	require.NoError(t, readRow(t, f.db, query, &uid))
	return uid
}

func globalPutReplacementBody(t *testing.T, id string) []byte {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(embeddedCreateBody(t, id, "Replacement"), &document))
	delete(document, "description")
	delete(document, "supplementalSemanticIds")
	delete(document, "supplementalSemanticId")
	document["endpoints"] = []any{map[string]any{"interface": "SUBMODEL-3.0", "protocolInformation": map[string]string{"href": "https://example.test/updated-endpoint"}}}
	document["semanticId"] = map[string]any{"type": "ExternalReference", "keys": []any{map[string]string{"type": "GlobalReference", "value": "urn:fixture:updated-semantic"}}}
	body, err := json.Marshal(document)
	require.NoError(t, err)
	return body
}

func requireGlobalPutCreated(t *testing.T, f *scopeFixture, client environmentReadClient, id string, result testenv.HTTPResult) embeddedCreateState {
	t.Helper()
	require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
	require.Equal(t, client.base+globalDescriptorPutPath(id), result.Header.Get("Location"))
	state := globalDescriptorState(t, f, id)
	require.EqualValues(t, 1, state.rows)
	require.Positive(t, state.revision)
	require.Empty(t, result.Header.Get("ETag"))
	read := client.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusOK, read.Status, string(read.Body))
	require.NotEmpty(t, read.Header.Get("ETag"))
	require.JSONEq(t, string(read.Body), string(result.Body))
	return state
}

func requireGlobalPutNoContent(t *testing.T, f *scopeFixture, id string, result testenv.HTTPResult) embeddedCreateState {
	t.Helper()
	require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
	require.Empty(t, result.Body)
	require.Empty(t, result.Header.Get("Location"))
	state := globalDescriptorState(t, f, id)
	require.Empty(t, result.Header.Get("ETag"))
	return state
}

func verifyGlobalPutLifecycle(t *testing.T, f *scopeFixture, client environmentReadClient, id string, rebacEnabled bool) {
	t.Helper()
	parent := id + ":embedded"
	inline := seedInlineGlobalDescriptor(t, f, id, parent)
	original := embeddedCreateBody(t, id, "Original")
	failed := putGlobalDescriptor(t, client, "writer", id, original, "If-Match", "*")
	require.Equal(t, http.StatusPreconditionFailed, failed.Status, string(failed.Body))
	require.Empty(t, globalDescriptorState(t, f, id))
	created := putGlobalDescriptor(t, client, "writer", id, original, "If-None-Match", "*")
	before := requireGlobalPutCreated(t, f, client, id, created)
	require.Equal(t, inline, embeddedCreateStoredState(t, f, parent, id))
	var originalData struct {
		IDShort        string         `json:"idShort"`
		Administration map[string]any `json:"administration"`
	}
	require.NoError(t, json.Unmarshal(created.Body, &originalData))
	require.Equal(t, "Original", originalData.IDShort)
	_, creator := originalData.Administration["creator"]
	require.Equal(t, rebacEnabled, creator)

	uid := globalPutUUID(t, f, id)
	previous := client.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusOK, previous.Status, string(previous.Body))
	previousTag := previous.Header.Get("ETag")
	require.NotEmpty(t, previousTag)
	body := globalPutReplacementBody(t, id)
	masked := client.request(t, "maskedPut", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusNotFound, masked.Status, string(masked.Body))
	require.Empty(t, masked.Header.Get("ETag"))
	changed := putGlobalDescriptor(t, client, "maskedPut", id, body, "If-Match", previousTag)
	after := requireGlobalPutNoContent(t, f, id, changed)
	require.Equal(t, before.physicalID, after.physicalID)
	require.Greater(t, after.revision, before.revision)
	require.Equal(t, uid, globalPutUUID(t, f, id))
	require.Equal(t, inline, embeddedCreateStoredState(t, f, parent, id))
	read := client.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusOK, read.Status, string(read.Body))
	require.JSONEq(t, string(body), string(read.Body))
	require.NotEmpty(t, read.Header.Get("ETag"))
	require.NotEqual(t, previousTag, read.Header.Get("ETag"))

	stale := putGlobalDescriptor(t, client, "writer", id, original, "If-Match", previousTag)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	condition := putGlobalDescriptor(t, client, "writer", id, original, "If-None-Match", "*")
	require.Equal(t, http.StatusPreconditionFailed, condition.Status, string(condition.Body))
	noOp := putGlobalDescriptor(t, client, "writer", id, body, "If-Match", read.Header.Get("ETag"))
	require.Equal(t, after, requireGlobalPutNoContent(t, f, id, noOp))
	latest := client.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, read.Body, latest.Body)
	require.Equal(t, read.Header.Get("ETag"), latest.Header.Get("ETag"))
}

func verifyGlobalPutRules(t *testing.T, f *scopeFixture, client environmentReadClient, prefix string, sameDenial bool) {
	t.Helper()
	id := prefix + ":policy"
	initial := putGlobalDescriptor(t, client, "writer", id, embeddedCreateBody(t, id, "Before"), "", "")
	requireGlobalPutCreated(t, f, client, id, initial)
	for _, example := range []struct{ actor, name string }{{"named", "Authorized"}, {"createOnly", "After"}} {
		before := globalDescriptorState(t, f, id)
		denied := putGlobalDescriptor(t, client, example.actor, id, embeddedCreateBody(t, id, example.name), "", "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Equal(t, before, globalDescriptorState(t, f, id))
	}
	moved := putGlobalDescriptor(t, client, "transition", id, embeddedCreateBody(t, id, "After"), "", "")
	requireGlobalPutNoContent(t, f, id, moved)

	limited := prefix + ":limited"
	missing := putGlobalDescriptor(t, client, "named", limited, embeddedCreateBody(t, limited, "Outside"), "", "")
	require.Equal(t, http.StatusForbidden, missing.Status, string(missing.Body))
	require.Empty(t, globalDescriptorState(t, f, limited))
	permittedID := limited + ":authorized-create"
	permitted := putGlobalDescriptor(t, client, "named", permittedID, embeddedCreateBody(t, permittedID, "Authorized"), "", "")
	requireGlobalPutCreated(t, f, client, permittedID, permitted)
	stored := putGlobalDescriptor(t, client, "writer", limited, embeddedCreateBody(t, limited, "Authorized"), "", "")
	before := requireGlobalPutCreated(t, f, client, limited, stored)
	changed := putGlobalDescriptor(t, client, "named", limited, embeddedCreateBody(t, limited, "Outside"), "", "")
	require.Equal(t, http.StatusForbidden, changed.Status, string(changed.Body))
	require.Empty(t, changed.Header.Get("ETag"))
	require.Equal(t, before, globalDescriptorState(t, f, limited))
	if sameDenial {
		require.Equal(t, globalDescriptorErrorMessages(t, missing.Body), globalDescriptorErrorMessages(t, changed.Body))
	}
	mismatch := putGlobalDescriptor(t, client, "writer", id, embeddedCreateBody(t, limited, "Mismatch"), "", "")
	require.Equal(t, http.StatusBadRequest, mismatch.Status, string(mismatch.Body))
}

func verifyGlobalPutRelationships(t *testing.T, f *scopeFixture, client environmentReadClient, prefix, issuer string) {
	t.Helper()
	id := prefix + ":scoped"
	body := embeddedCreateBody(t, id, "Scoped")
	denied := putGlobalDescriptor(t, client, "foreignPutCreator", id, body, "", "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, globalDescriptorState(t, f, id))
	created := putGlobalDescriptor(t, client, "sameScopePutCreator", id, body, "", "")
	before := requireGlobalPutCreated(t, f, client, id, created)
	uid := globalPutUUID(t, f, id)
	alpha := f.service(t, f.alpha, "alpha")
	var ownerCount int
	ownerQuery := dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.Ex{
		"object_key": rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid), "relation": "owner", "subject_key": rebac.UserKey(issuer, "sameScopePutCreator"),
	})
	require.NoError(t, readRow(t, alpha, ownerQuery, &ownerCount))
	require.Equal(t, 1, ownerCount)
	embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeSubmodelDescriptor, uid, "peerPutEditor", "editor")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeSubmodelDescriptor, uid, "localPutEditor", "editor")
	foreign := putGlobalDescriptor(t, client, "peerPutEditor", id, globalPutReplacementBody(t, id), "", "")
	require.Equal(t, http.StatusForbidden, foreign.Status, string(foreign.Body))
	require.Equal(t, before, globalDescriptorState(t, f, id))
	update := putGlobalDescriptor(t, client, "localPutEditor", id, globalPutReplacementBody(t, id), "", "")
	after := requireGlobalPutNoContent(t, f, id, update)
	require.Equal(t, before.physicalID, after.physicalID)
	require.Equal(t, uid, globalPutUUID(t, f, id))
	owner := putGlobalDescriptor(t, client, "sameScopePutCreator", id, globalPutReplacementBody(t, id), "", "")
	require.Equal(t, after, requireGlobalPutNoContent(t, f, id, owner))
	admin := grant(rebac.RepositoryKey(rebac.TypeSubmodelDescriptor))
	admin.SubjectIssuer, admin.SubjectName, admin.Relation = issuer, prefix+":localPutAdmin", "admin"
	admin.SubjectKey = rebac.UserKey(issuer, admin.SubjectName)
	require.True(t, insertGrant(t, alpha, admin))
	updatedByAdmin := putGlobalDescriptor(t, client, admin.SubjectName, id, embeddedCreateBody(t, id, "Admin"), "", "")
	afterAdmin := requireGlobalPutNoContent(t, f, id, updatedByAdmin)
	require.Equal(t, after.physicalID, afterAdmin.physicalID)
	verifyGlobalPutDerivedHold(t, f, client, prefix, id, uid, issuer, afterAdmin)
}

func verifyGlobalPutDerivedHold(t *testing.T, f *scopeFixture, client environmentReadClient, prefix, id, descriptorUID, issuer string, before embeddedCreateState) {
	t.Helper()
	source := prefix + ":source"
	storeMetadataFixture(t, f, types.NewSubmodel(source))
	edge := linkedResourceGrant(t, f, rebac.TypeSubmodel, source, issuer, "derivedPutEditor")
	edge.Relation = rebac.RelationEditor
	alpha := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, alpha, edge))
	record := dialect.Insert("rebac_derivation").Rows(goqu.Record{
		"object_uuid": descriptorUID, "object_type": rebac.TypeSubmodelDescriptor, "source_uuid": edge.ObjectUUID, "source_type": rebac.TypeSubmodel,
	})
	query, args, err := record.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = alpha.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	derived := putGlobalDescriptor(t, client, "derivedPutEditor", id, embeddedCreateBody(t, id, "Derived"), "", "")
	require.Equal(t, http.StatusServiceUnavailable, derived.Status, string(derived.Body))
	require.Equal(t, before, globalDescriptorState(t, f, id))
}
