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
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const shellDescriptorPutID = "urn:fixture:root-descriptor:put"
const shellDescriptorPutActor = "rootDescriptorWriter"
const shellDescriptorPutObserver = "rootDescriptorReader"
const shellDescriptorPutCreatedAt = "2025-12-01T10:00:00Z"

func shellDescriptorPutRules() []map[string]any {
	claim := func(actor, right, name string) map[string]any {
		rule := elementReadTestRule(actor, "/shell-descriptors/*")
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{right}
		if name != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aasdesc#idShort", name)}}
		}
		return rule
	}
	return []map[string]any{
		elementReadTestRule(shellDescriptorPutObserver, "/shell-descriptors/*"),
		claim(shellDescriptorPutActor, "CREATE", ""), claim(shellDescriptorPutActor, "UPDATE", ""),
		claim("rootDescriptorTransition", "UPDATE", "Original"), claim("rootDescriptorTransition", "UPDATE", "Updated"),
		claim("rootDescriptorAbsentDenied", "CREATE", "Forbidden"), claim("rootDescriptorExistingDenied", "UPDATE", "Forbidden"),
		claim("rootDescriptorStoredOnly", "UPDATE", "Original"), claim("rootDescriptorProposedOnly", "UPDATE", "Updated"),
	}
}

func rootDescriptorPutRequest(t *testing.T, api environmentReadClient, actor, path string, body []byte, header, value string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if header != "" {
		headers[header] = value
	}
	return testenv.DoHTTP(t, http.MethodPut, api.base+path, body, headers)
}

func rootDescriptorPutBody(t *testing.T, id, label, date string, endpoints bool) []byte {
	t.Helper()
	var input map[string]any
	require.NoError(t, json.Unmarshal(shellDescriptorWriteBody(t, id, "urn:fixture:put-global", "standalone"), &input))
	input["idShort"], input["createdAt"] = label, date
	if endpoints {
		input["endpoints"] = []map[string]any{{"interface": "AAS-3.0", "protocolInformation": map[string]any{"href": "https://example.test/put"}}}
	}
	body, err := json.Marshal(input)
	require.NoError(t, err)
	return body
}

func TestRootShellDescriptorPutThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	issuer, issue := recorderTestIdentity(t)
	rules := shellDescriptorPutRules()
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	for _, part := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(part, func(t *testing.T) {
			legacy, protected := newFixture(t), newFixture(t)
			guarded := embeddedMutationEnvironment(t, protected, issuer, "root-shell-descriptor-put", rules)
			integrated := part != "aasregistryservice"
			settings := []string{"REBAC_ENABLED=false", "GENERAL_DISCOVERYINTEGRATION=" + strconv.FormatBool(integrated)}
			pinned := append(append([]string{}, guarded...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
				"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
			for _, arm := range []struct {
				name string
				f    *scopeFixture
				env  []string
			}{{"legacy", legacy, pinned}, {"guarded", protected, guarded}} {
				t.Run(arm.name, func(t *testing.T) {
					api := environmentReadClient{base: startPolicyService(t, processBinary(t, part), append(arm.env, settings...)), issue: issue}
					verifyRootDescriptorPutCreate(t, arm.f, api, part == "digitaltwinregistryservice", integrated)
					verifyRootDescriptorPutUpdate(t, arm.f, api, part == "digitaltwinregistryservice", integrated)
					verifyRootDescriptorPutGraphChange(t, arm.f, api)
				})
			}
		})
	}
}

func verifyRootDescriptorPutCreate(t *testing.T, f *scopeFixture, api environmentReadClient, dtr, integrated bool) {
	t.Helper()
	path := ownedMatchRoute(shellDescriptorPutID)
	denied := rootDescriptorPutRequest(t, api, "rootDescriptorAbsentDenied", path,
		rootDescriptorPutBody(t, shellDescriptorPutID, "Original", shellDescriptorPutCreatedAt, false), "", "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Contains(t, string(denied.Body), "InsertAdministrationShellDescriptor")
	require.Empty(t, denied.Header.Get("ETag"))
	mismatch := rootDescriptorPutBody(t, shellDescriptorPutID+":different", "Original", shellDescriptorPutCreatedAt, false)
	if !dtr {
		bad := rootDescriptorPutRequest(t, api, shellDescriptorPutActor, path, mismatch, "", "")
		require.Equal(t, http.StatusBadRequest, bad.Status, string(bad.Body))
		mismatch = rootDescriptorPutBody(t, shellDescriptorPutID, "Original", shellDescriptorPutCreatedAt, false)
	}
	created := rootDescriptorPutRequest(t, api, shellDescriptorPutActor, path, mismatch, "If-None-Match", "*")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	location, err := url.Parse(created.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, path, location.Path)
	require.Empty(t, created.Header.Get("ETag"))
	var document map[string]any
	require.NoError(t, json.Unmarshal(created.Body, &document))
	require.Equal(t, shellDescriptorPutID, document["id"])
	if dtr {
		require.Equal(t, shellDescriptorPutCreatedAt, ownedMatchCanonicalDates(t, created.Body)["createdAt"])
	} else {
		require.NotContains(t, document, "createdAt")
	}
	if integrated {
		root, discovery := readRootDescriptorIdentity(t, f, shellDescriptorPutID), readRootDiscoveryIdentity(t, f, shellDescriptorPutID)
		assertIntegratedDescriptorLinks(t, f, root.id, discovery.id, 2)
	}
}

func getPutDescriptor(t *testing.T, api environmentReadClient) testenv.HTTPResult {
	t.Helper()
	res := api.request(t, shellDescriptorPutObserver, http.MethodGet, ownedMatchRoute(shellDescriptorPutID), nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.NotEmpty(t, res.Header.Get("ETag"))
	return res
}

func verifyRootDescriptorPutUpdate(t *testing.T, f *scopeFixture, api environmentReadClient, dtr, integrated bool) {
	t.Helper()
	path := ownedMatchRoute(shellDescriptorPutID)
	prior := getPutDescriptor(t, api)
	tag := prior.Header.Get("ETag")
	revision := descriptorDeleteRevision(t, f, "aasDescriptor", shellDescriptorPutID)
	verifyRootDescriptorUpdateDenials(t, api, path)
	stale := rootDescriptorPutRequest(t, api, shellDescriptorPutActor, path, prior.Body, "If-Match", `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	noChange := rootDescriptorPutRequest(t, api, shellDescriptorPutActor, path, prior.Body, "If-Match", tag)
	require.Equal(t, http.StatusNoContent, noChange.Status, string(noChange.Body))
	require.Equal(t, tag, getPutDescriptor(t, api).Header.Get("ETag"))
	require.Equal(t, revision, descriptorDeleteRevision(t, f, "aasDescriptor", shellDescriptorPutID))
	verifyRootDescriptorScalarEdit(t, f, api, prior.Body, tag, dtr, integrated)
}

func verifyRootDescriptorUpdateDenials(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	body := rootDescriptorPutBody(t, shellDescriptorPutID, "Updated", shellDescriptorPutCreatedAt, false)
	for _, actor := range []string{"rootDescriptorExistingDenied", "rootDescriptorStoredOnly", "rootDescriptorProposedOnly"} {
		denied := rootDescriptorPutRequest(t, api, actor, path, body, "", "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Contains(t, string(denied.Body), "PutAssetAdministrationShellDescriptorById")
		require.Empty(t, denied.Header.Get("ETag"))
	}
}

func verifyRootDescriptorScalarEdit(t *testing.T, f *scopeFixture, api environmentReadClient, previous []byte, tag string, dtr, integrated bool) {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(previous, &doc))
	doc["idShort"], doc["assetType"], doc["createdAt"] = "Updated", "Motor", "2025-12-02T10:00:00Z"
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	root := readRootDescriptorIdentity(t, f, shellDescriptorPutID)
	var previousDiscovery int64
	if integrated {
		previousDiscovery = descriptorDeleteRevision(t, f, "discoveryEntry", shellDescriptorPutID)
	}
	changed := rootDescriptorPutRequest(t, api, "rootDescriptorTransition", ownedMatchRoute(shellDescriptorPutID), body, "If-Match", tag)
	require.Equal(t, http.StatusNoContent, changed.Status, string(changed.Body))
	require.Empty(t, changed.Body)
	require.Empty(t, changed.Header.Get("Location"))
	after := getPutDescriptor(t, api)
	require.NotEqual(t, tag, after.Header.Get("ETag"))
	require.NoError(t, json.Unmarshal(after.Body, &doc))
	require.Equal(t, "Updated", doc["idShort"])
	if dtr {
		require.Equal(t, shellDescriptorPutCreatedAt, ownedMatchCanonicalDates(t, after.Body)["createdAt"])
	}
	require.Equal(t, root, readRootDescriptorIdentity(t, f, shellDescriptorPutID))
	if integrated {
		require.Equal(t, previousDiscovery, descriptorDeleteRevision(t, f, "discoveryEntry", shellDescriptorPutID))
		entry := readRootDiscoveryIdentity(t, f, shellDescriptorPutID)
		assertIntegratedDescriptorLinks(t, f, root.id, entry.id, 2)
	}
}

func verifyRootDescriptorPutGraphChange(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	path := ownedMatchRoute(shellDescriptorPutID)
	before := getPutDescriptor(t, api)
	revision := descriptorDeleteRevision(t, f, "aasDescriptor", shellDescriptorPutID)
	var input map[string]any
	require.NoError(t, json.Unmarshal(before.Body, &input))
	input["endpoints"] = []map[string]any{{"interface": "AAS-3.0", "protocolInformation": map[string]any{"href": "https://example.test/put"}}}
	body, err := json.Marshal(input)
	require.NoError(t, err)
	res := rootDescriptorPutRequest(t, api, shellDescriptorPutActor, path, body, "If-Match", before.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	require.Greater(t, descriptorDeleteRevision(t, f, "aasDescriptor", shellDescriptorPutID), revision)
	after := getPutDescriptor(t, api)
	require.JSONEq(t, string(body), string(after.Body))
}

func TestRootShellDescriptorPutChecksScopedRelationships(t *testing.T) {
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := embeddedMutationEnvironment(t, f, issuer, "root-shell-descriptor-put-scope", shellDescriptorPutRules())
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	seedRootPutCreator(t, alpha, issuer)
	api := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	path := ownedMatchRoute(shellDescriptorPutID)
	created := rootDescriptorPutRequest(t, api, "scopeCreator", path,
		rootDescriptorPutBody(t, shellDescriptorPutID, "Original", shellDescriptorPutCreatedAt, false), "If-None-Match", "*")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	root := readRootDescriptorIdentity(t, f, shellDescriptorPutID)
	assertRootDescriptorOwner(t, alpha, root.uuid, rebac.UserKey(issuer, "scopeCreator"), 1)
	assertRootDescriptorOwner(t, beta, root.uuid, rebac.UserKey(issuer, "scopeCreator"), 0)
	embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeAASDescriptor, root.uuid, "scopePeer", rebac.RelationOwner)
	entry := readRootDiscoveryIdentity(t, f, shellDescriptorPutID)
	assertRootDescriptorDerivation(t, alpha, entry.uuid, root.uuid)
	assertRootDescriptorDerivation(t, beta, entry.uuid, "")
	stored := getPutDescriptor(t, api)
	blocked := rootDescriptorPutRequest(t, api, "scopePeer", path, stored.Body, "", "")
	require.Equal(t, http.StatusForbidden, blocked.Status, string(blocked.Body))
	accepted := rootDescriptorPutRequest(t, api, "scopeCreator", path, stored.Body, "If-Match", stored.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, accepted.Status, string(accepted.Body))
}

func seedRootPutCreator(t *testing.T, db *sql.DB, issuer string) {
	t.Helper()
	creator := grant("repository:aas_descriptor")
	creator.Relation, creator.SubjectIssuer, creator.SubjectName = "creator", issuer, "scopeCreator"
	creator.SubjectKey = rebac.UserKey(issuer, creator.SubjectName)
	require.True(t, insertGrant(t, db, creator))
}
