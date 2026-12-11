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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const embeddedPutParent = "urn:fixture:embedded-put:"
const embeddedPutObserver = "embeddedPutObserver"
const embeddedPutCreator = "embeddedPutCreator"
const embeddedPutEditor = "embeddedPutEditor"
const embeddedPutChildTag = "child-tag"
const embeddedPutParentTag = "parent-tag"
const embeddedPutFirstDuplicate = "embeddedPutFirstDuplicate"
const embeddedPutOtherDuplicate = "embeddedPutOtherDuplicate"
const embeddedPutBlind = "embeddedPutBlind"

type embeddedPutCase struct {
	name, actor, owner, child, bodyID, idShort string
	condition, token                           string
	status, dtrStatus                          int
	changed                                    bool
}

func embeddedPutRules() []map[string]any {
	rules := []map[string]any{elementReadTestRule(embeddedPutObserver, embeddedRoute), elementReadTestRule(embeddedPutObserver, "/shell-descriptors/*"),
		elementReadTestRule(embeddedPutBlind, embeddedRoute, embeddedChildrenField)}
	for actor, right := range map[string]string{embeddedPutCreator: "CREATE", embeddedPutEditor: "UPDATE", embeddedPutBlind: "UPDATE"} {
		rule := elementReadTestRule(actor, embeddedRoute)
		rule["ACL"] = map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{right}, "ACCESS": "ALLOW"}
		rules = append(rules, rule)
	}
	for _, condition := range []struct{ actor, name string }{
		{embeddedPutFirstDuplicate, "Authorized"}, {embeddedPutFirstDuplicate, "ChangedAuthorized"}, {embeddedPutOtherDuplicate, "Retained"},
	} {
		rule := elementReadTestRule(condition.actor, embeddedRoute)
		rule["ACL"] = map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{"UPDATE"}, "ACCESS": "ALLOW"}
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(embeddedChildrenField+".idShort", condition.name)}}
		rules = append(rules, rule)
	}
	return rules
}

func TestEmbeddedDescriptorPutThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	components := []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"}
	for _, part := range components {
		seedEmbeddedDeleteOwner(t, f, embeddedPutParent+part, 101)
	}
	seedEmbeddedDeleteDuplicate(t, f)
	seedEmbeddedPutDuplicatePosition(t, f)
	issuer, issue := recorderTestIdentity(t)
	env := embeddedMutationEnvironment(t, f, issuer, "embedded-descriptor-put", embeddedPutRules())
	for _, part := range components {
		t.Run(part, func(t *testing.T) {
			client := environmentReadClient{base: startPolicyService(t, processBinary(t, part), env), issue: issue}
			for _, tc := range knownEmbeddedPutCases(embeddedPutParent + part) {
				t.Run(tc.name, func(t *testing.T) {
					verifyEmbeddedPutCase(t, f, client, tc, part == "digitaltwinregistryservice")
				})
			}
			verifyScopedEmbeddedPutRelationships(t, f, client, embeddedPutParent+part, issuer, part != "digitaltwinregistryservice")
			if part == "aasregistryservice" {
				verifyEmbeddedPutDuplicate(t, f, client)
			}
		})
	}
}

func knownEmbeddedPutCases(owner string) []embeddedPutCase {
	occupied, missing := deleteChildID(0), "urn:a:put-conditional"
	lateExisting, lateCreate := deleteChildID(100), deleteChildID(99)+"-created"
	return []embeddedPutCase{
		{"late-existing", embeddedPutEditor, owner, lateExisting, lateExisting, "LateReplacement", "", "", http.StatusNoContent, 0, true},
		{"late-create", embeddedPutCreator, owner, lateCreate, lateCreate, "LateCreate", "", "", http.StatusCreated, 0, true},
		{"create-right-on-occupied", embeddedPutCreator, owner, occupied, occupied, "ChangedChild", "", "", http.StatusForbidden, 0, false},
		{"update-right-on-missing", embeddedPutEditor, owner, missing, missing, "CreatedChild", "", "", http.StatusForbidden, 0, false},
		{"stale-update", embeddedPutEditor, owner, occupied, occupied, "ChangedChild", "If-Match", `"stale"`, http.StatusPreconditionFailed, 0, false},
		{"wildcard-none-on-occupied", embeddedPutEditor, owner, occupied, occupied, "ChangedChild", "If-None-Match", "*", http.StatusPreconditionFailed, 0, false},
		{"update-exact-validator", embeddedPutEditor, owner, occupied, occupied, "ChangedChild", "If-Match", embeddedPutChildTag, http.StatusNoContent, 0, true},
		{"no-op-exact-validator", embeddedPutEditor, owner, occupied, occupied, "ChangedChild", "If-Match", embeddedPutChildTag, http.StatusNoContent, 0, false},
		{"no-op-stale-validator", embeddedPutEditor, owner, occupied, occupied, "ChangedChild", "If-Match", `"stale"`, http.StatusPreconditionFailed, 0, false},
		{"wildcard-match-absent", embeddedPutCreator, owner, missing, missing, "CreatedChild", "If-Match", "*", http.StatusPreconditionFailed, 0, false},
		{"exact-none-match-absent", embeddedPutCreator, owner, missing, missing, "CreatedChild", "If-None-Match", embeddedPutParentTag, http.StatusPreconditionFailed, 0, false},
		{"exact-match-absent", embeddedPutCreator, owner, missing, missing, "CreatedChild", "If-Match", embeddedPutParentTag, http.StatusCreated, 0, true},
		{"create-none-match", embeddedPutCreator, owner, "urn:a:put-create", "urn:a:put-create", "CreatedChild", "If-None-Match", "*", http.StatusCreated, 0, true},
		{"mismatched-id-update", embeddedPutEditor, owner, occupied, "urn:a:different-id", "PathWins", "", "", http.StatusBadRequest, http.StatusNoContent, true},
		{"mismatched-id-create", embeddedPutCreator, owner, "urn:a:put-address", "urn:a:different-id", "PathWins", "", "", http.StatusBadRequest, http.StatusCreated, true},
		{"read-mask-ignored", embeddedPutBlind, owner, occupied, occupied, "BlindReplacement", "", "", http.StatusNoContent, 0, true},
		{"empty-body-id", embeddedPutCreator, owner, "urn:a:put-empty-id", "", "InvalidChild", "", "", http.StatusBadRequest, 0, false},
		{"missing-parent", embeddedPutCreator, embeddedPutParent + "missing", "urn:a:missing-owner", "urn:a:missing-owner", "Child", "", "", http.StatusNotFound, 0, false},
	}
}

func putEmbeddedDescriptor(t *testing.T, client environmentReadClient, tc embeddedPutCase, body []byte, validator string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + client.issue(tc.actor, "environment-read", time.Now().Add(time.Hour))}
	if tc.condition != "" {
		headers[tc.condition] = validator
	}
	return testenv.DoHTTP(t, http.MethodPut, client.base+embeddedDeletePath(tc.owner, tc.child), body, headers)
}

func putCaseValidator(t *testing.T, client environmentReadClient, tc embeddedPutCase) string {
	t.Helper()
	path := "/shell-descriptors/" + common.EncodeString(tc.owner)
	switch tc.token {
	case embeddedPutChildTag:
		path = embeddedDeletePath(tc.owner, tc.child)
	case embeddedPutParentTag:
	default:
		return tc.token
	}
	res := client.request(t, embeddedPutObserver, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.NotEmpty(t, res.Header.Get("ETag"))
	return res.Header.Get("ETag")
}

func putCaseBody(t *testing.T, tc embeddedPutCase) []byte {
	t.Helper()
	body := embeddedCreateBody(t, tc.bodyID, tc.idShort)
	if tc.bodyID != "" {
		return body
	}
	var document map[string]any
	require.NoError(t, json.Unmarshal(body, &document))
	document["id"] = ""
	data, err := json.Marshal(document)
	require.NoError(t, err)
	return data
}

func verifyEmbeddedPutCase(t *testing.T, f *scopeFixture, client environmentReadClient, tc embeddedPutCase, dtr bool) {
	t.Helper()
	before := embeddedCreateStoredState(t, f, tc.owner, tc.child)
	position := embeddedPutPosition(t, f, before.physicalID)
	different := embeddedCreateStoredState(t, f, tc.owner, tc.bodyID)
	beforeChild := getAddressedEmbedded(t, client, embeddedPutObserver, tc.owner, tc.child, "")
	res := putEmbeddedDescriptor(t, client, tc, putCaseBody(t, tc), putCaseValidator(t, client, tc))
	status := tc.status
	if dtr && tc.dtrStatus != 0 {
		status = tc.dtrStatus
	}
	require.Equal(t, status, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	after := embeddedCreateStoredState(t, f, tc.owner, tc.child)
	afterChild := getAddressedEmbedded(t, client, embeddedPutObserver, tc.owner, tc.child, "")
	if tc.bodyID != tc.child {
		wrong := embeddedCreateStoredState(t, f, tc.owner, tc.bodyID)
		require.Equal(t, different.rows, wrong.rows)
		require.Equal(t, different.physicalID, wrong.physicalID)
	}
	if !tc.changed || status >= http.StatusBadRequest {
		require.Equal(t, before, after)
		require.Equal(t, beforeChild.Header.Get("ETag"), afterChild.Header.Get("ETag"))
		if beforeChild.Status == http.StatusOK {
			require.Equal(t, beforeChild.Body, afterChild.Body)
		}
		require.Empty(t, res.Header.Get("Location"))
		return
	}
	if status == http.StatusNoContent {
		require.Equal(t, position, embeddedPutPosition(t, f, after.physicalID))
	}
	require.Greater(t, after.revision, before.revision)
	require.EqualValues(t, 1, after.rows)
	require.Equal(t, http.StatusOK, afterChild.Status, string(afterChild.Body))
	require.NotEqual(t, beforeChild.Header.Get("ETag"), afterChild.Header.Get("ETag"))
	verifyEmbeddedPutSuccess(t, client, tc, res, before, after, afterChild)
}

func embeddedPutPosition(t *testing.T, f *scopeFixture, id int64) int {
	t.Helper()
	var position int
	selected := dialect.From("submodel_descriptor").Select("position").Where(goqu.C("descriptor_id").Eq(id))
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("coalesce", selected, -1)), &position))
	return position
}

func verifyEmbeddedPutSuccess(t *testing.T, client environmentReadClient, tc embeddedPutCase, res testenv.HTTPResult, before, after embeddedCreateState, stored testenv.HTTPResult) {
	t.Helper()
	var document struct {
		ID      string `json:"id"`
		IDShort string `json:"idShort"`
	}
	require.NoError(t, json.Unmarshal(stored.Body, &document))
	require.Equal(t, tc.child, document.ID)
	require.Equal(t, tc.idShort, document.IDShort)
	if res.Status == http.StatusCreated {
		require.Zero(t, before.rows)
		require.NotZero(t, after.physicalID)
		require.Equal(t, client.base+embeddedDeletePath(tc.owner, tc.child), res.Header.Get("Location"))
		require.JSONEq(t, string(stored.Body), string(res.Body))
		return
	}
	require.Equal(t, before.physicalID, after.physicalID)
	require.Empty(t, res.Body)
	require.Empty(t, res.Header.Get("Location"))
}

func verifyScopedEmbeddedPutRelationships(t *testing.T, f *scopeFixture, client environmentReadClient, parent, issuer string, enabled bool) {
	t.Helper()
	var resource string
	parentQuery := dialect.From("aas_descriptor").Join(goqu.T("descriptor"), goqu.On(goqu.I("aas_descriptor.descriptor_id").Eq(goqu.I("descriptor.id")))).
		Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(parent))
	require.NoError(t, readRow(t, f.db, parentQuery, &resource))
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, resource, "embeddedPutViewer", "viewer")
	embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeAASDescriptor, resource, "embeddedPutForeignEditor", "editor")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, resource, "embeddedPutRelationEditor", "editor")
	for _, tc := range []embeddedPutCase{
		{actor: "embeddedPutViewer", owner: parent, child: deleteChildID(3), bodyID: deleteChildID(3), idShort: "ScopedReplacement", status: http.StatusForbidden},
		{actor: "embeddedPutForeignEditor", owner: parent, child: deleteChildID(3), bodyID: deleteChildID(3), idShort: "ScopedReplacement", status: http.StatusForbidden},
	} {
		verifyEmbeddedPutCase(t, f, client, tc, false)
	}
	if enabled {
		verifyEmbeddedPutCase(t, f, client, embeddedPutCase{actor: "embeddedPutRelationEditor", owner: parent, child: deleteChildID(3),
			bodyID: deleteChildID(3), idShort: "ScopedReplacement", status: http.StatusNoContent, changed: true}, false)
		verifyEmbeddedPutCase(t, f, client, embeddedPutCase{actor: "embeddedPutRelationEditor", owner: parent, child: "urn:a:put-related",
			bodyID: "urn:a:put-related", idShort: "ScopedCreate", status: http.StatusCreated, changed: true}, false)
		return
	}
	verifyEmbeddedPutCase(t, f, client, embeddedPutCase{actor: "embeddedPutRelationEditor", owner: parent, child: deleteChildID(3),
		bodyID: deleteChildID(3), idShort: "ScopedReplacement", status: http.StatusForbidden}, false)
}

func seedEmbeddedPutDuplicatePosition(t *testing.T, f *scopeFixture) {
	t.Helper()
	owner := dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(embeddedDuplicateOwner))
	positions := goqu.Case().When(goqu.C("id_short").Eq("Authorized"), 0).Else(2)
	query, args, err := dialect.Update("submodel_descriptor").Set(goqu.Record{"position": positions}).
		Where(goqu.C("aas_descriptor_id").Eq(owner), goqu.C("id").Eq(deleteChildID(0))).ToSQL()
	require.NoError(t, err)
	result, err := f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 2, changed)
}

func verifyEmbeddedPutDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient) {
	t.Helper()
	owner, id := embeddedDuplicateOwner, deleteChildID(0)
	const firstPosition = 0
	before := embeddedCreateStoredState(t, f, owner, id)
	require.EqualValues(t, 2, before.rows)
	require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
	first := embeddedFirstDescriptorAtPosition(t, f, owner, id, firstPosition)
	require.NotEqual(t, before.physicalID, first)
	for _, tc := range []embeddedPutCase{
		{actor: embeddedPutOtherDuplicate, owner: owner, child: id, bodyID: id, idShort: "Retained", status: http.StatusForbidden},
		{actor: embeddedPutFirstDuplicate, owner: owner, child: id, bodyID: id, idShort: "ChangedAuthorized", status: http.StatusNoContent},
	} {
		res := putEmbeddedDescriptor(t, client, tc, putCaseBody(t, tc), "")
		require.Equal(t, tc.status, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
		if tc.status == http.StatusForbidden {
			require.Equal(t, before, embeddedCreateStoredState(t, f, owner, id))
			require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
		}
	}
	require.Equal(t, first, embeddedFirstDescriptorAtPosition(t, f, owner, id, firstPosition))
	require.Equal(t, []string{"Retained", "ChangedAuthorized"}, embeddedDuplicateChildNames(t, f))
	after := embeddedCreateStoredState(t, f, owner, id)
	require.Equal(t, before.rows, after.rows)
	require.Greater(t, after.revision, before.revision)
}

func embeddedFirstDescriptorAtPosition(t *testing.T, f *scopeFixture, owner, id string, position int) int64 {
	t.Helper()
	var physicalID int64
	parent := dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(owner))
	row := dialect.From("submodel_descriptor").Select("descriptor_id").Where(goqu.C("aas_descriptor_id").Eq(parent), goqu.C("id").Eq(id), goqu.C("position").Eq(position))
	require.NoError(t, readRow(t, f.db, row, &physicalID))
	return physicalID
}
