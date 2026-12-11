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
	"net/http"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func linkedPointValuePatchRules() []any {
	var rules []any
	for _, mount := range []string{"environment", "repository"} {
		prefix := "urn:fixture:linked-root-value-patch:" + mount + ":"
		root := linkedFullPath(prefix+"shell", prefix+"submodel")
		parent := "/shells/" + common.EncodeString(prefix+"shell")
		point := root + "/submodel-elements/Reading"
		for _, actor := range []string{"observe", "writer", "fieldDenied", "beforeOnly"} {
			rules = append(rules, elementReadTestRule(actor, parent))
		}
		rules = append(rules, elementReadTestRule("observe", point+"/$value"),
			elementReadTestRule("writer", point, "$sme#value"))
		for _, actor := range []string{"writer", "fieldDenied", "noShellRead", "beforeOnly"} {
			grant := elementReadTestRule(actor, root+"/submodel-elements/*/$value")
			grant["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
			if actor == "fieldDenied" {
				grant["FORMULA"] = map[string]any{"$and": []any{grant["FORMULA"], queryFieldEquals("$sm#idShort", "Hidden")}}
			}
			if actor == "beforeOnly" {
				grant["FORMULA"] = map[string]any{"$and": []any{grant["FORMULA"], queryFieldEquals("$sme#value", "initial")}}
			}
			rules = append(rules, grant)
		}
	}
	return rules
}

func TestProtectedLinkedPointValuePatch(t *testing.T) {
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "aasrepositoryservice", linkedPointValuePatchRules())
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			target, shell, supplier, _, _ := seedLinkedRootValuePatch(t, f, mount.name)
			root := linkedFullPath(shell, target) + "/submodel-elements/"
			verifyLinkedPointValuePatchHTTP(t, f, mount.api, root, target)
			verifyLinkedPointValuePatchRevocation(t, f, home, issuer, mount.api, root+"Reading/$value", target, shell, supplier)
		})
	}
}

func verifyLinkedPointValuePatchHTTP(t *testing.T, f *scopeFixture, api environmentReadClient, root, target string) {
	t.Helper()
	point := root + "Reading/$value"
	before := api.request(t, "observe", http.MethodGet, point, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, test := range []struct {
		actor, suffix, raw, match string
		want                      int
	}{
		{"beforeOnly", "Reading/$value", `"rejected"`, `"stale"`, 500},
		{"beforeOnly", "Reading/$value", `"rejected"`, "", 500},
		{"writer", "Reading/$value", `"changed"`, tag, 204},
		{"writer", "Flag/$value", `true`, "", 204},
		{"writer", "Flag/$value", `null`, "", 204},
		{"writer", "Flag/$value", `"bad"`, "", 400},
		{"writer", "Unknown/$value", `"rejected"`, "", 404},
		{"writer", "Reading/$value", `"rejected"`, tag, 412},
		{"noShellRead", "Reading/$value", `"rejected"`, "", 403},
		{"fieldDenied", "Reading/$value", `"rejected"`, "", 403},
		{"fieldDenied", "Unknown/$value", `"rejected"`, "", 403},
	} {
		got := linkedRootValuePatchRequest(t, api, test.actor, root+test.suffix, test.raw, test.match)
		require.Equal(t, test.want, got.Status, string(got.Body))
		if test.actor == "beforeOnly" {
			requirePropertyValuePostStateDenial(t, got.Status, got.Header, got.Body)
			still := api.request(t, "observe", http.MethodGet, point, nil, "")
			require.Equal(t, tag, still.Header.Get("ETag"))
			require.Equal(t, "initial", storedLinkedRootValue(t, f, target))
		}
		if test.want == http.StatusNoContent {
			require.Empty(t, got.Body)
			require.NotEmpty(t, got.Header.Get("ETag"))
		} else {
			require.Empty(t, got.Header.Get("ETag"))
		}
	}
	hidden := api.request(t, "writer", http.MethodGet, root+"Reading", nil, "")
	require.Equal(t, http.StatusOK, hidden.Status, string(hidden.Body))
	require.JSONEq(t, `{"modelType":"Property","idShort":"Reading","valueType":"xs:string"}`, string(hidden.Body))
	observed := api.request(t, "observe", http.MethodGet, point, nil, "")
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	require.JSONEq(t, `"changed"`, string(observed.Body))
	require.Equal(t, "changed", storedLinkedRootValue(t, f, target))
}

func verifyLinkedPointValuePatchRevocation(t *testing.T, f *scopeFixture, home *sql.DB, issuer string,
	api environmentReadClient, path, target, shell, supplier string,
) {
	t.Helper()
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "inheritedWriter")))
	editor := linkedResourceGrant(t, f, rebac.TypeAAS, supplier, issuer, "inheritedWriter")
	editor.Relation = "editor"
	require.True(t, insertGrant(t, home, editor))
	object := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "inheritedWriter").ObjectUUID
	shellFixtureApproval(t, home, object, editor.ObjectUUID, true)
	permitted := linkedRootValuePatchRequest(t, api, "inheritedWriter", path, `"inherited"`, "")
	require.Equal(t, http.StatusNoContent, permitted.Status, string(permitted.Body))
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	removed, err := rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(editor.ObjectUUID, object))
	require.NoError(t, err)
	require.Len(t, removed, 1)
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- linkedRootValuePatchRequest(t, api, "inheritedWriter", path, `"rejected"`, "") }()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	require.Equal(t, "inherited", storedLinkedRootValue(t, f, target))
}
