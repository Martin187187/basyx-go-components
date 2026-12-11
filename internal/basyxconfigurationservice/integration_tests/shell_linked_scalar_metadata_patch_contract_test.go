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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func linkedScalarMetadataPatchRules() []any {
	var rules []any
	for _, mount := range []string{"environment", "repository"} {
		prefix := "urn:fixture:linked-root-value-patch:" + mount + ":"
		parent := "/shells/" + common.EncodeString(prefix+"shell")
		for _, actor := range []string{"observe", "writer", "fieldDenied", "beforeOnly", "move"} {
			rules = append(rules, elementReadTestRule(actor, parent))
		}
	}
	const route = "/shells/*/submodels/*/$metadata"
	rules = append(rules, elementReadTestRule("observe", route), elementReadTestRule("writer", route, "$sm#idShort"))
	for _, test := range []struct{ actor, short string }{
		{"writer", ""}, {"noShellRead", ""}, {"fieldDenied", "Hidden"},
		{"beforeOnly", "Visible"}, {"move", "Visible"}, {"move", "Renamed"},
	} {
		update := elementReadTestRule(test.actor, route)
		update["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		if test.short != "" {
			update["FORMULA"] = map[string]any{"$and": []any{update["FORMULA"], queryFieldEquals("$sm#idShort", test.short)}}
		}
		rules = append(rules, update)
	}
	return rules
}

func TestProtectedLinkedScalarMetadataPatch(t *testing.T) {
	issuer, issue := recorderTestIdentity(t)
	f, home, _, standalone, composed, _ := directCreateProcessesWithIdentity(t, "aasrepositoryservice",
		linkedScalarMetadataPatchRules(), issuer, issue, "SERVER_STRICTVERIFICATION=off")
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			target, shell, supplier, dangling, unlinked := seedLinkedRootValuePatch(t, f, mount.name)
			path := linkedFullPath(shell, target) + "/$metadata"
			verifyLinkedScalarMetadataPatchHTTP(t, f, mount.api, path, linkedFullPath(shell, dangling)+"/$metadata",
				linkedFullPath(shell, unlinked)+"/$metadata", target, dangling, unlinked)
			verifyLinkedScalarMetadataRevocation(t, f, home, issuer, mount.api, path, target, shell, supplier)
		})
	}
}

func verifyLinkedScalarMetadataPatchHTTP(t *testing.T, f *scopeFixture, api environmentReadClient,
	path, danglingPath, unlinkedPath, target, dangling, unlinked string,
) {
	t.Helper()
	before := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, test := range []struct {
		actor, url, id, match string
		fields                map[string]any
		want                  int
	}{
		{"writer", path, target, tag, map[string]any{"category": "REVIEW", "kind": "Template"}, 204},
		{"writer", path, "", "", map[string]any{"category": "REJECTED"}, 422},
		{"writer", path, "different", "", nil, 400},
		{"writer", path, target, tag, map[string]any{"category": "REJECTED"}, 412},
		{"writer", danglingPath, dangling, "", nil, 404},
		{"writer", unlinkedPath, unlinked, "", nil, 404},
		{"noShellRead", path, target, "", nil, 403},
		{"fieldDenied", path, target, "", nil, 404},
		{"beforeOnly", path, target, "", map[string]any{"idShort": "Renamed"}, 403},
		{"move", path, target, "", map[string]any{"idShort": "Renamed"}, 204},
		{"writer", path, target, "", map[string]any{"category": nil}, 204},
	} {
		got := linkedScalarMetadataPatchRequest(t, api, test.actor, test.url, test.id, test.fields, test.match)
		require.Equal(t, test.want, got.Status, string(got.Body))
		if test.want == http.StatusNoContent {
			require.Empty(t, got.Body)
			require.NotEmpty(t, got.Header.Get("ETag"))
		} else {
			require.Empty(t, got.Header.Get("ETag"))
		}
	}
	masked := api.request(t, "writer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
	require.NotContains(t, string(masked.Body), "Renamed")
	observed := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	require.Contains(t, string(observed.Body), "Renamed")
	require.Contains(t, string(observed.Body), "Template")
	require.NotContains(t, string(observed.Body), "category")
	require.Equal(t, "initial", storedLinkedRootValue(t, f, target))
}

func linkedScalarMetadataPatchRequest(t *testing.T, api environmentReadClient, actor, path, target string,
	fields map[string]any, match string,
) testenv.HTTPResult {
	t.Helper()
	doc := map[string]any{"modelType": "Submodel"}
	if target != "" {
		doc["id"] = target
	}
	for name, value := range fields {
		doc[name] = value
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return linkedRootValuePatchRequest(t, api, actor, path, string(raw), match)
}

func verifyLinkedScalarMetadataRevocation(t *testing.T, f *scopeFixture, home *sql.DB, issuer string,
	api environmentReadClient, path, target, shell, supplier string,
) {
	t.Helper()
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "inheritedWriter")))
	editor := linkedResourceGrant(t, f, rebac.TypeAAS, supplier, issuer, "inheritedWriter")
	editor.Relation = "editor"
	require.True(t, insertGrant(t, home, editor))
	object := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "inheritedWriter").ObjectUUID
	shellFixtureApproval(t, home, object, editor.ObjectUUID, true)
	permitted := linkedScalarMetadataPatchRequest(t, api, "inheritedWriter", path, target, map[string]any{"category": "INHERITED"}, "")
	require.Equal(t, http.StatusNoContent, permitted.Status, string(permitted.Body))
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	removed, err := rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(editor.ObjectUUID, object))
	require.NoError(t, err)
	require.Len(t, removed, 1)
	done := make(chan testenv.HTTPResult, 1)
	go func() {
		done <- linkedScalarMetadataPatchRequest(t, api, "inheritedWriter", path, target, map[string]any{"category": "REJECTED"}, "")
	}()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	q := dialect.From("submodel").Select("category").Where(goqu.C("submodel_identifier").Eq(target))
	var category string
	require.NoError(t, readRow(t, f.db, q, &category))
	require.Equal(t, "INHERITED", category)
}
