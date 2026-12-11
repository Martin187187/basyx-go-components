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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func TestScopedSubmodelBatchValuesThroughOrdinaryServices(t *testing.T) {
	f := newFixture(t)
	for _, fixture := range []string{"full_submodel_list", "restrict_policy_follower", "isolated_admin_publisher", "isolate_create_writer"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, fixture))
	}
	keys := f.installReadKeys(t, f.protected, f.old, f.beta)
	joined := scope{Name: "alpha", Logins: []string{f.alpha}, Controllers: []string{f.reader}, Managers: []string{f.old},
		ProtectedReaders: []string{f.protected}, ProtectedWriters: []string{f.beta}, StartupPublisher: f.alpha}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": []scope{joined}, "archivedPolicyScopes": []string{"beta"}}))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	editor := elementReadTestRule("batch-editor", "/submodels/*", "$sme#value")
	editor["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	restricted := elementReadTestRule("different-model-editor", "/submodels/*")
	restricted["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	restricted["FORMULA"] = map[string]any{"$and": []any{restricted["FORMULA"], queryFieldEquals("$sm#idShort", "DifferentModel")}}
	unsupported := elementReadTestRule("semantic-only-editor", "/submodels/*")
	unsupported["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	unsupported["FORMULA"] = map[string]any{"$and": []any{unsupported["FORMULA"], queryFieldEquals("$sm#semanticId.keys[].value", "MissingKey")}}
	independent := elementReadTestRule("batch-independent-editor", "/submodels/*")
	independent["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	claim := independent["FORMULA"]
	independent["FORMULA"] = map[string]any{"$and": []any{claim,
		map[string]any{"$or": []any{claim, queryFieldEquals("$sm#idShort", "DifferentModel")}}}}
	reader := elementReadTestRule("batch-reader", "/submodels/*")
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []map[string]any{editor, restricted, unsupported, independent, reader}}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "submodel-value-batch")
	require.NoError(t, err)
	issuer, issue := recorderTestIdentity(t)
	const id = "urn:full:page:01"
	installBatchValueEditor(t, f, issuer, id)
	env := batchValueEnvironment(t, f, keys, issuer)
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(service, func(t *testing.T) {
			c := environmentReadClient{base: startPolicyService(t, processBinary(t, service), env), issue: issue}
			verifyBatchValueUpdate(t, c, "/submodels/"+common.EncodeString(id)+"/$value", service)
		})
	}
}

func batchValueEnvironment(t *testing.T, f *scopeFixture, keys map[string]string, issuer string) []string {
	t.Helper()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	return []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"REBAC_ENABLED=true", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected),
		"RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected])),
		"RLS_PV_PROTECTED_WRITER_DSN=" + policyProcessDSN(f, f.beta),
		"RLS_PV_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.beta])),
		"RLS_PV_MANAGER_DSN=" + policyProcessDSN(f, f.old),
		"RLS_PV_MANAGER_BINDING_KEY_FILE=" + privateFile(t, dir, "manager.key", []byte(keys[f.old]))}
}

func installBatchValueEditor(t *testing.T, f *scopeFixture, issuer, id string) {
	t.Helper()
	var resource string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(id)), &resource))
	actor := rebac.Principal{Issuer: issuer, Subject: "relationship-editor"}
	target := rebac.Grant{ObjectKey: rebac.ResourceKey(rebac.TypeSubmodel, resource), ObjectType: rebac.TypeSubmodel,
		ObjectUUID: resource, Relation: rebac.RelationEditor, SubjectType: rebac.TypeUser, SubjectKey: actor.UserKey(),
		SubjectIssuer: actor.Issuer, SubjectName: actor.Subject, CreatedBy: "batch-fixture"}
	db := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, db, target))
	admin := grant("repository:submodel")
	admin.Relation, admin.SubjectIssuer, admin.SubjectName = rebac.RelationAdmin, issuer, "batch-admin"
	admin.SubjectKey = rebac.UserKey(issuer, admin.SubjectName)
	require.True(t, insertGrant(t, db, admin))
}

func verifyBatchValueUpdate(t *testing.T, c environmentReadClient, path, service string) {
	t.Helper()
	initial := c.request(t, "batch-reader", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, initial.Status, string(initial.Body))
	originalTag := initial.Header.Get("ETag")
	require.NotEmpty(t, originalTag)
	accepted := patchBatchValues(t, c, path, "batch-editor", `{"P001":"`+service+`","P002":null}`, originalTag)
	require.Equal(t, http.StatusNoContent, accepted.Status, string(accepted.Body))
	current := c.request(t, "batch-reader", http.MethodGet, path, nil, "")
	currentTag := current.Header.Get("ETag")
	require.NotEqual(t, originalTag, currentTag)
	require.Contains(t, string(current.Body), `"P001":"`+service+`"`)
	require.NotContains(t, string(current.Body), `"P002"`)
	require.Contains(t, string(current.Body), `"P103":"visible"`)
	denied := patchBatchValues(t, c, path, "batch-reader", `{"P001":"Denied"}`, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	verifyBatchValueDenials(t, c, path)
	stale := patchBatchValues(t, c, path, "batch-editor", `{"P001":"Stale"}`, originalTag)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	unknown := patchBatchValues(t, c, path, "batch-editor", `{"P001":"Partial","Unknown":"Unknown"}`, "")
	require.Equal(t, http.StatusNotFound, unknown.Status, string(unknown.Body))
	malformed := patchBatchValues(t, c, path, "batch-editor", `{"P001":9}`, "")
	require.Equal(t, http.StatusBadRequest, malformed.Status, string(malformed.Body))
	require.Equal(t, http.StatusNotModified, c.request(t, "batch-reader", http.MethodGet, path, nil, currentTag).Status)
	delegated := patchBatchValues(t, c, path, "relationship-editor", `{"P003":"Scoped editor"}`, currentTag)
	require.Equal(t, http.StatusNoContent, delegated.Status, string(delegated.Body))
	got := c.request(t, "batch-reader", http.MethodGet, path, nil, "")
	require.Contains(t, string(got.Body), `"P003":"Scoped editor"`)
}

func verifyBatchValueDenials(t *testing.T, c environmentReadClient, path string) {
	t.Helper()
	missing := "/submodels/" + common.EncodeString("urn:batch:missing") + "/$value"
	payload := `{"P001":"Denied"}`
	for _, actor := range []string{"different-model-editor", "semantic-only-editor"} {
		hidden := patchBatchValues(t, c, path, actor, payload, "")
		absent := patchBatchValues(t, c, missing, actor, payload, "")
		require.Equal(t, http.StatusForbidden, hidden.Status, string(hidden.Body))
		require.Equal(t, http.StatusForbidden, absent.Status, string(absent.Body))
		require.Empty(t, hidden.Header.Get("ETag"))
		require.Empty(t, absent.Header.Get("ETag"))
		require.Equal(t, batchValueMessages(t, hidden.Body), batchValueMessages(t, absent.Body))
	}
	for _, actor := range []string{"batch-editor", "batch-independent-editor", "batch-admin"} {
		authorized := patchBatchValues(t, c, missing, actor, payload, "")
		require.Equal(t, http.StatusNotFound, authorized.Status, string(authorized.Body))
		require.Empty(t, authorized.Header.Get("ETag"))
	}
}

func batchValueMessages(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var response struct {
		Messages []map[string]any `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &response))
	require.Len(t, response.Messages, 1)
	delete(response.Messages[0], "timestamp")
	return response.Messages
}

func patchBatchValues(t *testing.T, c environmentReadClient, path, actor, payload, etag string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + c.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if etag != "" {
		headers["If-Match"] = etag
	}
	return testenv.DoHTTP(t, http.MethodPatch, c.base+path, []byte(payload), headers)
}
