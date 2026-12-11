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
	"io"
	"mime"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const attachmentShellID = "urn:fixture:attachment-shell"
const attachmentSubmodelID = "urn:fixture:attachment-submodel"

func seedOrdinaryAttachmentReads(t *testing.T, f *scopeFixture) {
	t.Helper()
	storeMetadataFixture(t, f, types.NewSubmodel(attachmentSubmodelID))
	shell := types.NewAssetAdministrationShell(attachmentShellID, types.NewAssetInformation(types.AssetKindInstance))
	shell.SetSubmodels([]types.IReference{types.NewReference(types.ReferenceTypesModelReference,
		[]types.IKey{types.NewKey(types.KeyTypesSubmodel, attachmentSubmodelID)})})
	persistShellFixture(t, f, shell)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "attachment_read_data"))
}

func attachmentReadRules() []map[string]any {
	const direct = "/submodels/*/submodel-elements/*/attachment"
	const linked = "/shells/*/submodels/*/submodel-elements/*/attachment"
	parent := "/shells/" + common.EncodeString(attachmentShellID)
	elements := "/submodels/" + common.EncodeString(attachmentSubmodelID) + "/submodel-elements"
	maskRoot := elementReadTestRule("attachmentMaskedRoot", elements+"/Download/attachment", "$sme.Download")
	maskRoot["OBJECTS"] = []map[string]string{{"ROUTE": elements + "/Download/attachment"}, {"ROUTE": elements + "/Missing/attachment"}}
	return []map[string]any{
		elementReadTestRule("attachmentReader", direct),
		elementReadTestRule("attachmentReader", linked),
		elementReadTestRule("attachmentReader", parent),
		elementReadTestRule("attachmentMasked", direct, "$sme#value"),
		elementReadTestRule("attachmentMasked", linked, "$sme#value"),
		elementReadTestRule("attachmentMasked", parent),
		elementReadTestRule("attachmentNoShell", linked),
		maskRoot,
	}
}

func verifyOrdinaryAttachmentReads(t *testing.T, environment, shell, direct environmentReadClient) {
	t.Helper()
	root := "/submodels/" + common.EncodeString(attachmentSubmodelID)
	linked := "/shells/" + common.EncodeString(attachmentShellID) + root
	for _, mount := range []struct {
		name   string
		client environmentReadClient
		prefix string
	}{
		{"Environment direct", environment, root}, {"Submodel Repository", direct, root},
		{"Environment linked", environment, linked}, {"Shell Repository", shell, linked},
	} {
		t.Run("attachment/"+mount.name, func(t *testing.T) {
			prefix := mount.prefix + "/submodel-elements/"
			verifyAttachmentHeaders(t, mount.client, prefix+"Download/attachment")
			verifyAttachmentStatuses(t, mount.client, prefix)
		})
	}
	for _, client := range []environmentReadClient{environment, direct} {
		for _, part := range []string{"Download", "Missing"} {
			result := attachmentHTTP(t, client, "attachmentMaskedRoot", root+"/submodel-elements/"+part+"/attachment", nil)
			require.Equal(t, http.StatusNotFound, result.status, string(result.body))
			require.Empty(t, result.headers.Get("ETag"))
		}
	}
	noShell := attachmentHTTP(t, shell, "attachmentNoShell", linked+"/submodel-elements/Download/attachment", nil)
	require.Equal(t, http.StatusForbidden, noShell.status, string(noShell.body))
}

func verifyAttachmentHeaders(t *testing.T, client environmentReadClient, route string) {
	t.Helper()
	result := attachmentHTTP(t, client, "attachmentReader", route, nil)
	require.Equal(t, http.StatusOK, result.status, string(result.body))
	require.Equal(t, strings.Repeat("file", 70000), string(result.body))
	require.Equal(t, "application/json", result.headers.Get("Content-Type"))
	require.Equal(t, "nosniff", result.headers.Get("X-Content-Type-Options"))
	kind, attributes, err := mime.ParseMediaType(result.headers.Get("Content-Disposition"))
	require.NoError(t, err)
	require.Equal(t, "attachment", kind)
	require.Equal(t, "manual.json", attributes["filename"])
	tag := result.headers.Get("ETag")
	require.NotEmpty(t, tag)
	ranged := attachmentHTTP(t, client, "attachmentReader", route, map[string]string{"Range": "bytes=1-3", "If-Range": tag})
	require.Equal(t, http.StatusOK, ranged.status)
	require.Equal(t, result.body, ranged.body)
	require.Empty(t, ranged.headers.Get("Accept-Ranges"))
	require.Equal(t, tag, ranged.headers.Get("ETag"))
	unchanged := attachmentHTTP(t, client, "attachmentReader", route, map[string]string{"If-None-Match": tag})
	require.Equal(t, http.StatusNotModified, unchanged.status)
	require.Equal(t, tag, unchanged.headers.Get("ETag"))
	require.Empty(t, unchanged.body)
	stale := attachmentHTTP(t, client, "attachmentReader", route, map[string]string{"If-Match": `"stale"`})
	require.Equal(t, http.StatusPreconditionFailed, stale.status)
}

func verifyAttachmentStatuses(t *testing.T, client environmentReadClient, prefix string) {
	t.Helper()
	for _, tc := range []struct {
		actor, part string
		status      int
	}{
		{"attachmentReader", "OrdinaryProperty", http.StatusMethodNotAllowed},
		{"attachmentReader", "Missing", http.StatusNotFound},
		{"attachmentReader", "EmptyFile", http.StatusNotFound},
		{"attachmentReader", "NoAttachment", http.StatusNotFound},
		{"attachmentMasked", "Download", http.StatusNotFound},
		{"attachmentMasked", "Remote", http.StatusNotFound},
		{"attachmentOutsider", "Download", http.StatusForbidden},
	} {
		response := attachmentHTTP(t, client, tc.actor, prefix+tc.part+"/attachment", nil)
		require.Equal(t, tc.status, response.status, "%s %s: %s", tc.actor, tc.part, response.body)
		require.Empty(t, response.headers.Get("ETag"))
	}
	redirect := attachmentHTTP(t, client, "attachmentReader", prefix+"Remote/attachment", nil)
	require.Equal(t, http.StatusFound, redirect.status)
	require.Equal(t, "https://example.test/remote-fixture", redirect.headers.Get("Location"))
	require.Empty(t, redirect.headers.Get("ETag"))
	require.Empty(t, redirect.body)
	legacy := attachmentHTTP(t, client, "attachmentReader", prefix+"LegacyFile/attachment", nil)
	require.Equal(t, http.StatusOK, legacy.status, string(legacy.body))
	require.Equal(t, "legacy", string(legacy.body))
}

type attachmentFixtureResponse struct {
	status  int
	headers http.Header
	body    []byte
}

func attachmentHTTP(t *testing.T, client environmentReadClient, actor, route string, headers map[string]string) attachmentFixtureResponse {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, client.base+route, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+client.issue(actor, "environment-read", time.Now().Add(time.Hour)))
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	connection := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := connection.Do(request) // #nosec G107 G704 -- isolated ordinary service fixture.
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return attachmentFixtureResponse{status: response.StatusCode, headers: response.Header, body: body}
}

func TestAttachmentCutoverRejectsRawPrivilegeOnReferencedObjects(t *testing.T) {
	for _, fixture := range []string{"", "attachment_acl_owner", "attachment_acl_grant", "attachment_acl_public", "attachment_acl_role_setting"} {
		label := fixture
		if fixture == "" {
			label = "unreferenced ACL remains independent"
		}
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			f.installSigningKey(t, f.protected)
			scopes := f.split()
			scopes[0].ProtectedReaders = []string{f.protected}
			require.NoError(t, f.executeFixture(t.Context(), f.db, "attachment_acl_data"))
			if fixture != "" {
				require.NoError(t, f.executeFixture(t.Context(), f.db, fixture))
				require.ErrorContains(t, f.migrate(t, scopes...), "ENFORCEMENT-ATTACHMENT-ACL")
				var state string
				require.NoError(t, readRow(t, f.db, dialect.From("public.basyxsystem").Select("enforcement_state"), &state))
				require.Equal(t, common.EnforcementLegacy, state)
				return
			}
			require.NoError(t, f.migrate(t, scopes...))
		})
	}
}

func TestProtectedAttachmentDeleteThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	for _, mount := range []struct{ component, prefix string }{
		{"submodelrepositoryservice", ""},
		{"aasrepositoryservice", "/shells/" + common.EncodeString(attachmentShellID)},
	} {
		t.Run(mount.component, func(t *testing.T) {
			f := newFixture(t)
			seedOrdinaryAttachmentReads(t, f)
			actor, issuer, home, standalone, environment := startAttachmentWriteProcesses(t, f, mount.component)
			edge := linkedResourceGrant(t, f, rebac.TypeSubmodel, attachmentSubmodelID, issuer, actor)
			edge.Relation = rebac.RelationEditor
			other := f.service(t, f.beta, "beta")
			require.True(t, insertGrant(t, other, edge))
			root := mount.prefix + "/submodels/" + common.EncodeString(attachmentSubmodelID) + "/submodel-elements/"
			current := attachmentHTTP(t, standalone, "attachmentReader", root+"Download/attachment", nil)
			require.Equal(t, http.StatusOK, current.status, string(current.body))
			tag := current.headers.Get("ETag")
			require.NotEmpty(t, tag)
			denied := standalone.request(t, actor, http.MethodDelete, root+"Download/attachment", nil, tag)
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
			require.True(t, insertGrant(t, home, edge))
			verifyFileAttachmentDelete(t, standalone, environment, actor, root, tag)
		})
	}
}

func startAttachmentWriteProcesses(t *testing.T, f *scopeFixture, component string) (string, string, *sql.DB, environmentReadClient, environmentReadClient) {
	t.Helper()
	const actor = "attachmentEditor"
	issuer, issue := recorderTestIdentity(t)
	rules := attachmentReadRules()
	rules = append(rules, elementReadTestRule(actor, "/shells/"+common.EncodeString(attachmentShellID)))
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, local, _, standalone, environment, _ := startDirectCreateProcesses(t, f, component, policy, issuer, issue)
	return actor, issuer, local, standalone, environment
}

func verifyFileAttachmentDelete(t *testing.T, standalone, environment environmentReadClient, actor, root, tag string) {
	t.Helper()
	managed := root + "Download/attachment"
	stale := standalone.request(t, actor, http.MethodDelete, managed, nil, `"old"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	require.Equal(t, tag, attachmentHTTP(t, environment, "attachmentReader", managed, nil).headers.Get("ETag"))
	removed := standalone.request(t, actor, http.MethodDelete, managed, nil, tag)
	require.Equal(t, http.StatusOK, removed.Status, string(removed.Body))
	require.Empty(t, removed.Body)
	require.Empty(t, removed.Header.Get("ETag"))
	for _, name := range []string{"Download", "LegacyFile", "Remote", "EmptyFile"} {
		path := root + name + "/attachment"
		cleared := environment.request(t, actor, http.MethodDelete, path, nil, "")
		require.Equal(t, http.StatusOK, cleared.Status, string(cleared.Body))
		require.Empty(t, cleared.Header.Get("ETag"))
		after := attachmentHTTP(t, standalone, "attachmentReader", path, nil)
		require.Equal(t, http.StatusNotFound, after.status, string(after.body))
		require.Empty(t, after.headers.Get("ETag"))
	}
}

func TestProtectedAttachmentPutThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	for _, mount := range []struct{ component, prefix string }{
		{"submodelrepositoryservice", ""},
		{"aasrepositoryservice", "/shells/" + common.EncodeString(attachmentShellID)},
	} {
		t.Run(mount.component, func(t *testing.T) {
			f := newFixture(t)
			seedOrdinaryAttachmentReads(t, f)
			actor, issuer, home, standalone, environment := startAttachmentWriteProcesses(t, f, mount.component)
			edge := linkedResourceGrant(t, f, rebac.TypeSubmodel, attachmentSubmodelID, issuer, actor)
			edge.Relation = rebac.RelationEditor
			peer := f.service(t, f.beta, "beta")
			require.True(t, insertGrant(t, peer, edge))
			path := mount.prefix + "/submodels/" + common.EncodeString(attachmentSubmodelID) + "/submodel-elements/Download/attachment"
			current := attachmentHTTP(t, standalone, "attachmentReader", path, nil)
			require.Equal(t, http.StatusOK, current.status, string(current.body))
			verifyScopedFileAttachmentPut(t, f.db, standalone, environment, actor, path, current, func() {
				require.True(t, insertGrant(t, home, edge))
			})
		})
	}
}

func verifyScopedFileAttachmentPut(t *testing.T, db *sql.DB, standalone, environment environmentReadClient,
	actor, path string, current attachmentFixtureResponse, grant func(),
) {
	t.Helper()
	read := func() attachmentFixtureResponse {
		return attachmentHTTP(t, standalone, "attachmentReader", path, nil)
	}
	put := func(client environmentReadClient, value []byte, validator string, expected int) {
		response := putAttachmentFixture(t, client, actor, path, "replaced + data.pdf", "application/pdf", value,
			map[string]string{"If-Match": validator})
		require.Equal(t, expected, response.Status, string(response.Body))
	}
	tag := current.headers.Get("ETag")
	require.NotEmpty(t, tag)
	count := rowCount(t, db, "pg_largeobject_metadata")
	put(standalone, []byte("peer scope"), tag, http.StatusForbidden)
	grant()
	put(environment, []byte("stale upload"), `"old"`, http.StatusPreconditionFailed)
	before := read()
	require.Equal(t, tag, before.headers.Get("ETag"))
	require.Equal(t, current.body, before.body)
	require.Equal(t, count, rowCount(t, db, "pg_largeobject_metadata"))
	replacement := []byte("%PDF-1.6\nexact restricted replacement")
	put(environment, replacement, tag, http.StatusNoContent)
	after := read()
	require.Equal(t, http.StatusOK, after.status)
	require.Equal(t, replacement, after.body)
	require.Equal(t, "application/pdf", after.headers.Get("Content-Type"))
	require.Equal(t, `attachment; filename="replaced + data.pdf"`, after.headers.Get("Content-Disposition"))
	require.NotEqual(t, tag, after.headers.Get("ETag"))
	require.Equal(t, count, rowCount(t, db, "pg_largeobject_metadata"))
	var staged int
	stage := goqu.S("basyx_enforcement").Table("binary_upload_stage")
	require.NoError(t, readRow(t, db, dialect.From(stage).Select(goqu.COUNT("*")), &staged))
	require.Zero(t, staged)
}
