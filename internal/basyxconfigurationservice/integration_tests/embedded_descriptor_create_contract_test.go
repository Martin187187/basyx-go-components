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
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const embeddedCreateRoute = "/shell-descriptors/*/submodel-descriptors"
const embeddedCreatePrefix = "urn:fixture:embedded-create:"
const embeddedCreateWriter = "embeddedCreateWriter"
const embeddedCreateObserver = "embeddedCreateObserver"
const embeddedCreateContext = "/registry-policy-create"

func embeddedCreateRules() []map[string]any {
	claim := func(actor string) map[string]any {
		rule := elementReadTestRule(actor, embeddedCreateRoute)
		rule["ACL"] = map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{"CREATE"}, "ACCESS": "ALLOW"}
		return rule
	}
	withField := func(actor, field, value string) map[string]any {
		rule := claim(actor)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(field, value)}}
		return rule
	}
	return []map[string]any{
		elementReadTestRule(embeddedCreateObserver, embeddedRoute),
		elementReadTestRule("embeddedCreateBlind", embeddedRoute, embeddedChildrenField),
		claim(embeddedCreateWriter), claim("embeddedCreateBlind"),
		withField("embeddedCreateNamed", "$aasdesc#submodelDescriptors[].idShort", "Authorized"),
		withField("embeddedCreateWrongOwner", "$aasdesc#idShort", "AnotherOwner"),
		withField("embeddedCreateIndependent", "$aasdesc#idShort", "AnotherOwner"), claim("embeddedCreateIndependent"),
		withField("embeddedCreateSemantic", "$smdesc#semanticId.keys[].value", "urn:create:semantic"),
		withField("embeddedCreateEndpoint", "$smdesc#endpoints[].protocolinformation.href", "https://example.test/SUBMODEL-3.0"),
	}
}

func TestEmbeddedDescriptorCreateThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	components := []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"}
	for _, part := range components {
		seedEmbeddedDeleteOwner(t, f, embeddedCreatePrefix+part, 100)
	}
	seedEmbeddedDeleteDuplicate(t, f)
	issuer, issue := recorderTestIdentity(t)
	env := append(embeddedMutationEnvironment(t, f, issuer, "embedded-descriptor-create", embeddedCreateRules()), "SERVER_CONTEXTPATH="+embeddedCreateContext)
	for _, part := range components {
		t.Run(part, func(t *testing.T) {
			dtr := part == "digitaltwinregistryservice"
			serviceEnv := slices.Clone(env)
			serviceEnv = append(serviceEnv, "GENERAL_SUPPORTSSINGULARSUPPLEMENTALSEMANTICID="+strconv.FormatBool(dtr))
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), serviceEnv, embeddedCreateContext), issue: issue}
			parent := embeddedCreatePrefix + part
			verifyEmbeddedCreateBody(t, client, parent, issuer, dtr)
			verifyEmbeddedWhitespaceDuplicate(t, f, client, parent)
			verifyEmbeddedCreateDecisions(t, f, client, parent)
			verifyEmbeddedCreateValidation(t, f, client, parent)
			verifyEmbeddedCreateRelationships(t, f, client, parent, issuer, !dtr)
			if part == "aasregistryservice" {
				verifyEmbeddedCreateHistoricalDuplicate(t, f, client)
				verifyEmbeddedCreateRace(t, f, client, parent)
			}
		})
	}
}

func embeddedCreateBody(t *testing.T, id, name string) []byte {
	t.Helper()
	var parent model.AssetAdministrationShellDescriptor
	require.NoError(t, parent.UnmarshalJSON([]byte(shellPointDocument)))
	child := parent.SubmodelDescriptors[0]
	child.Id, child.IdShort = id, name
	body, err := child.ToJsonable()
	require.NoError(t, err)
	body["semanticId"] = map[string]any{"type": "ExternalReference", "keys": []any{map[string]string{"type": "GlobalReference", "value": "urn:create:semantic"}}}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return data
}

func postEmbeddedDescriptor(t *testing.T, client environmentReadClient, actor, parent string, body []byte, tag string) testenv.HTTPResult {
	t.Helper()
	path := "/shell-descriptors/" + common.EncodeString(parent) + "/submodel-descriptors"
	headers := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if tag != "" {
		headers["If-Match"] = tag
	}
	return testenv.DoHTTP(t, http.MethodPost, client.base+path, body, headers)
}

func verifyEmbeddedCreateBody(t *testing.T, client environmentReadClient, parent, issuer string, dtr bool) {
	t.Helper()
	var previous string
	for _, id := range []string{"urn:z:authorized-beyond-page", "urn:a:authorized-first-page", "  "} {
		body := embeddedCreateBody(t, id, "CreatedChild")
		r := postEmbeddedDescriptor(t, client, embeddedCreateWriter, parent, body, previous)
		require.Equal(t, http.StatusCreated, r.Status, string(r.Body))
		require.Equal(t, client.base+embeddedDeletePath(parent, id), r.Header.Get("Location"))
		require.NotEmpty(t, r.Header.Get("ETag"))
		require.NotEqual(t, previous, r.Header.Get("ETag"))
		previous = r.Header.Get("ETag")
		var expected map[string]any
		require.NoError(t, json.Unmarshal(body, &expected))
		if dtr {
			expected["supplementalSemanticId"] = expected["supplementalSemanticIds"]
			delete(expected, "supplementalSemanticIds")
		} else {
			expected["administration"].(map[string]any)["creator"] = map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": issuer + "|" + embeddedCreateWriter}}}
		}
		want, err := json.Marshal(expected)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(r.Body))
		stored := getAddressedEmbedded(t, client, embeddedCreateObserver, parent, id, "")
		require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
		require.JSONEq(t, string(want), string(stored.Body))
	}
}

func verifyEmbeddedWhitespaceDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient, parent string) {
	t.Helper()
	const id = "  "
	state := embeddedCreateStoredState(t, f, parent, id)
	require.EqualValues(t, 1, state.rows)
	require.NotZero(t, state.physicalID)
	original := getAddressedEmbedded(t, client, embeddedCreateObserver, parent, id, "")
	require.Equal(t, http.StatusOK, original.Status, string(original.Body))
	res := postEmbeddedDescriptor(t, client, embeddedCreateWriter, parent, embeddedCreateBody(t, id, "DifferentChild"), "")
	require.Equal(t, http.StatusConflict, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	require.Empty(t, res.Header.Get("Location"))
	require.Equal(t, state, embeddedCreateStoredState(t, f, parent, id))
	retained := getAddressedEmbedded(t, client, embeddedCreateObserver, parent, id, "")
	require.Equal(t, http.StatusOK, retained.Status, string(retained.Body))
	require.Equal(t, original.Body, retained.Body)
	require.Equal(t, original.Header.Get("ETag"), retained.Header.Get("ETag"))
}

func verifyEmbeddedCreateDecisions(t *testing.T, f *scopeFixture, client environmentReadClient, parent string) {
	t.Helper()
	cases := []struct {
		actor, name, id, tag string
		status               int
	}{
		{"embeddedCreateWrongOwner", "Authorized", "denied-parent", "", http.StatusForbidden},
		{"embeddedCreateNamed", "NotAuthorized", "denied-proposed", "", http.StatusForbidden},
		{"embeddedCreateNamed", "Authorized", deleteChildID(0), "", http.StatusForbidden},
		{"embeddedCreateNamed", "NotAuthorized", deleteChildID(2), "", http.StatusConflict},
		{"embeddedCreateOutsider", "Authorized", "no-create-right", "", http.StatusForbidden},
		{embeddedCreateWriter, "Authorized", "stale", `"stale"`, http.StatusPreconditionFailed},
		{"embeddedCreateNamed", "Authorized", "allowed-proposed", "", http.StatusCreated},
		{"embeddedCreateSemantic", "Authorized", "allowed-semantic", "", http.StatusCreated},
		{"embeddedCreateEndpoint", "Authorized", "allowed-endpoint", "", http.StatusCreated},
		{"embeddedCreateBlind", "Authorized", "allowed-blind", "", http.StatusCreated},
		{"embeddedCreateIndependent", "Authorized", "allowed-independent", "", http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			before := embeddedCreateStoredState(t, f, parent, tc.id)
			res := postEmbeddedDescriptor(t, client, tc.actor, parent, embeddedCreateBody(t, tc.id, tc.name), tc.tag)
			require.Equal(t, tc.status, res.Status, string(res.Body))
			after := embeddedCreateStoredState(t, f, parent, tc.id)
			if tc.status == http.StatusCreated {
				require.EqualValues(t, 1, after.rows)
				require.Greater(t, after.revision, before.revision)
				return
			}
			require.Empty(t, res.Header.Get("ETag"))
			require.Empty(t, res.Header.Get("Location"))
			require.Equal(t, before, after)
		})
	}
}

func verifyEmbeddedCreateValidation(t *testing.T, f *scopeFixture, client environmentReadClient, parent string) {
	t.Helper()
	missing := "urn:fixture:embedded-create:missing"
	for _, tc := range []struct{ owner, id string }{
		{parent, "invalid-new-child"},
		{parent, deleteChildID(0)},
		{missing, "invalid-missing"},
	} {
		before := embeddedCreateStoredState(t, f, tc.owner, tc.id)
		body, err := json.Marshal(map[string]any{"id": tc.id, "endpoints": []any{}})
		require.NoError(t, err)
		res := postEmbeddedDescriptor(t, client, embeddedCreateWriter, tc.owner, body, "")
		require.Equal(t, http.StatusBadRequest, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
		require.Empty(t, res.Header.Get("Location"))
		require.Equal(t, before, embeddedCreateStoredState(t, f, tc.owner, tc.id))
	}
	const id = "urn:fixture:child-of-missing-owner"
	res := postEmbeddedDescriptor(t, client, embeddedCreateWriter, missing, embeddedCreateBody(t, id, "CreatedChild"), "")
	require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
	require.Contains(t, string(res.Body), "AAS Descriptor not found")
	require.Empty(t, res.Header.Get("ETag"))
	require.Equal(t, embeddedCreateState{}, embeddedCreateStoredState(t, f, missing, id))
}

type embeddedCreateState struct{ revision, rows, physicalID int64 }

func embeddedCreateStoredState(t *testing.T, f *scopeFixture, parent, child string) embeddedCreateState {
	t.Helper()
	state := embeddedCreateState{}
	parentKey := dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(parent))
	children := dialect.From("submodel_descriptor").Select(goqu.COUNT("*").As("count"), goqu.Func("coalesce", goqu.Func("min", goqu.C("descriptor_id")), 0).As("physical_id")).
		Where(goqu.C("aas_descriptor_id").Eq(parentKey), goqu.C("id").Eq(child))
	revision := dialect.From("resource_revision").Select("revision").Where(goqu.C("kind").Eq("aasDescriptor"), goqu.C("identifier").Eq(parent))
	dataset := dialect.From(children.As("matched")).Select(goqu.Func("coalesce", revision, 0), goqu.C("count"), goqu.C("physical_id"))
	require.NoError(t, readRow(t, f.db, dataset, &state.revision, &state.rows, &state.physicalID))
	return state
}

func verifyEmbeddedCreateRelationships(t *testing.T, f *scopeFixture, client environmentReadClient, parent, issuer string, rebacEnabled bool) {
	t.Helper()
	var uid string
	parentQuery := dialect.From("aas_descriptor").Join(goqu.T("descriptor"), goqu.On(goqu.I("aas_descriptor.descriptor_id").Eq(goqu.I("descriptor.id")))).
		Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(parent))
	require.NoError(t, readRow(t, f.db, parentQuery, &uid))
	embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeAASDescriptor, uid, "embeddedCreateForeignEditor", "editor")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, uid, "embeddedCreateViewer", "viewer")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, uid, "embeddedCreateEditor", "editor")
	editorStatus := http.StatusForbidden
	if rebacEnabled {
		editorStatus = http.StatusCreated
	}
	for actor, status := range map[string]int{"embeddedCreateForeignEditor": http.StatusForbidden, "embeddedCreateViewer": http.StatusForbidden, "embeddedCreateEditor": editorStatus} {
		res := postEmbeddedDescriptor(t, client, actor, parent, embeddedCreateBody(t, actor, "RelatedChild"), "")
		require.Equal(t, status, res.Status, string(res.Body))
	}
}

func verifyEmbeddedCreateHistoricalDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient) {
	t.Helper()
	body := embeddedCreateBody(t, deleteChildID(0), "Authorized")
	require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
	res := postEmbeddedDescriptor(t, client, "embeddedCreateNamed", embeddedDuplicateOwner, body, "")
	require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
}

func verifyEmbeddedCreateRace(t *testing.T, f *scopeFixture, client environmentReadClient, parent string) {
	t.Helper()
	const id = "urn:fixture:concurrent-embedded-create"
	body := embeddedCreateBody(t, id, "RaceChild")
	ready := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		go func() {
			var status int
			defer func() { results <- status }()
			<-ready
			status = postEmbeddedDescriptor(t, client, embeddedCreateWriter, parent, body, "").Status
		}()
	}
	close(ready)
	require.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, []int{<-results, <-results})
	require.EqualValues(t, 1, embeddedCreateStoredState(t, f, parent, id).rows)
}
