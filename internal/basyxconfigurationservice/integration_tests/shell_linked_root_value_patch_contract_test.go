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
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const linkedRootValueRoute = "/shells/*/submodels/*/$value"

func linkedRootValuePatchRules() []any {
	rules := []any{elementReadTestRule("observe", linkedRootValueRoute),
		elementReadTestRule("writer", linkedRootValueRoute, "$sme.Reading#value")}
	for _, mount := range []string{"environment", "repository"} {
		prefix := "urn:fixture:linked-root-value-patch:" + mount + ":"
		parent := "/shells/" + common.EncodeString(prefix+"shell")
		for _, actor := range []string{"observe", "writer", "fieldDenied", "narrow"} {
			rules = append(rules, elementReadTestRule(actor, parent))
		}
		rules = append(rules, elementReadTestRule("narrow", "/shells/"+common.EncodeString(prefix+"source")))
		update := elementReadTestRule("narrow", linkedFullPath(prefix+"shell", prefix+"submodel")+"/$value")
		update["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		rules = append(rules, update)
	}
	for _, actor := range []string{"writer", "noShellRead", "fieldDenied"} {
		update := elementReadTestRule(actor, linkedRootValueRoute)
		update["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		if actor == "fieldDenied" {
			update["FORMULA"] = map[string]any{"$and": []any{update["FORMULA"], queryFieldEquals("$sm#idShort", "Hidden")}}
		}
		rules = append(rules, update)
	}
	return rules
}

func TestProtectedLinkedRootValuePatch(t *testing.T) {
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "aasrepositoryservice", linkedRootValuePatchRules())
	other := f.service(t, f.beta, "beta")
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			target, shell, supplying, dangling, unlinked := seedLinkedRootValuePatch(t, f, mount.name)
			path := linkedFullPath(shell, target) + "/$value"
			verifyLinkedRootValuePatchHTTP(t, f, mount.api, path, linkedFullPath(shell, dangling)+"/$value",
				linkedFullPath(shell, unlinked)+"/$value", target)
			verifyLinkedRootValuePatchAuthority(t, f, home, other, issuer, mount.api, path, target, shell, supplying)
		})
	}
}

func seedLinkedRootValuePatch(t *testing.T, f *scopeFixture, mount string) (target, shell, supplier, dangling, unlinked string) {
	t.Helper()
	prefix := "urn:fixture:linked-root-value-patch:" + mount + ":"
	target, shell, supplier, dangling, unlinked = prefix+"submodel", prefix+"shell", prefix+"source", prefix+"dangling", prefix+"unlinked"
	caption, readingName, flagName, initial, disabled := "Visible", "Reading", "Flag", "initial", "false"
	for _, id := range []string{target, unlinked} {
		sm := types.NewSubmodel(id)
		sm.SetIDShort(&caption)
		reading, flag := types.NewProperty(types.DataTypeDefXSDString), types.NewProperty(types.DataTypeDefXSDBoolean)
		reading.SetIDShort(&readingName)
		reading.SetValue(&initial)
		flag.SetIDShort(&flagName)
		flag.SetValue(&disabled)
		sm.SetSubmodelElements([]types.ISubmodelElement{reading, flag})
		storeMetadataFixture(t, f, sm)
	}
	reference := func(id string) types.IReference {
		return types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)})
	}
	seedAppendShell(t, f, shell, "AddressedShell", []types.IReference{reference(target), reference(dangling)})
	seedAppendShell(t, f, supplier, "SupplyingShell", []types.IReference{reference(target)})
	return target, shell, supplier, dangling, unlinked
}

func verifyLinkedRootValuePatchHTTP(t *testing.T, f *scopeFixture, api environmentReadClient, path, dangling, unlinked, target string) {
	t.Helper()
	before := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	require.JSONEq(t, `{"Reading":"initial","Flag":false}`, string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, test := range []struct {
		actor, url, body, match string
		want                    int
	}{
		{"writer", path, `{"Reading":"committed","Flag":true}`, tag, 204},
		{"writer", path, `{"Reading":"rejected","Unknown":"x"}`, "", 404},
		{"writer", path, `{"Reading":"rejected","Flag":"not-a-bool"}`, "", 400},
		{"writer", path, `{"Reading":"rejected"}`, tag, 412},
		{"noShellRead", path, `{"Reading":"rejected"}`, "", 403},
		{"writer", unlinked, `{"Reading":"rejected"}`, "", 404},
		{"writer", dangling, `{"Reading":"rejected"}`, "", 404},
		{"fieldDenied", path, `{"Reading":"rejected"}`, "", 403},
		{"fieldDenied", dangling, `{"Reading":"rejected"}`, "", 403},
		{"writer", path, `{"Flag":null}`, "", 204},
	} {
		got := linkedRootValuePatchRequest(t, api, test.actor, test.url, test.body, test.match)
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
	require.NotContains(t, string(masked.Body), "committed")
	observed := api.request(t, "observe", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	require.JSONEq(t, `{"Reading":"committed"}`, string(observed.Body))
	require.Equal(t, "committed", storedLinkedRootValue(t, f, target))
}

func verifyLinkedRootValuePatchAuthority(t *testing.T, f *scopeFixture, home, other *sql.DB, issuer string,
	api environmentReadClient, path, target, shell, supplier string,
) {
	t.Helper()
	foreign := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "foreignWriter")
	foreign.Relation = "editor"
	require.True(t, insertGrant(t, other, foreign))
	require.True(t, insertGrant(t, other, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "foreignWriter")))
	outside := linkedRootValuePatchRequest(t, api, "foreignWriter", path, `{"Reading":"rejected"}`, "")
	require.Equal(t, http.StatusForbidden, outside.Status, string(outside.Body))

	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "inheritedWriter")))
	editor := linkedResourceGrant(t, f, rebac.TypeAAS, supplier, issuer, "inheritedWriter")
	editor.Relation = "editor"
	require.True(t, insertGrant(t, home, editor))
	shellFixtureApproval(t, home, foreign.ObjectUUID, editor.ObjectUUID, true)
	permitted := linkedRootValuePatchRequest(t, api, "inheritedWriter", path, `{"Reading":"inherited"}`, "")
	require.Equal(t, http.StatusNoContent, permitted.Status, string(permitted.Body))
	require.Equal(t, "inherited", storedLinkedRootValue(t, f, target))
	exact := linkedRootValuePatchRequest(t, api, "narrow", path, `{"Reading":"inherited"}`, "")
	require.Equal(t, http.StatusNoContent, exact.Status, string(exact.Body))
	alternate := linkedRootValuePatchRequest(t, api, "narrow", linkedFullPath(supplier, target)+"/$value", `{"Reading":"rejected"}`, "")
	require.Equal(t, http.StatusForbidden, alternate.Status, string(alternate.Body))

	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	removed, err := rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(editor.ObjectUUID, foreign.ObjectUUID))
	require.NoError(t, err)
	require.Len(t, removed, 1)
	done := make(chan testenv.HTTPResult, 1)
	go func() {
		done <- linkedRootValuePatchRequest(t, api, "inheritedWriter", path, `{"Reading":"rejected"}`, "")
	}()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	require.Equal(t, "inherited", storedLinkedRootValue(t, f, target))
}

func linkedRootValuePatchRequest(t *testing.T, api environmentReadClient, actor, path, body, match string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	return testenv.DoHTTP(t, http.MethodPatch, api.base+path, []byte(body), headers)
}

func storedLinkedRootValue(t *testing.T, f *scopeFixture, target string) string {
	t.Helper()
	q := dialect.From(goqu.T("property_element").As("p")).Select(goqu.I("p.value_text")).
		Join(goqu.T("submodel_element").As("e"), goqu.On(goqu.I("p.id").Eq(goqu.I("e.id")))).
		Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("s.id").Eq(goqu.I("e.submodel_id")))).
		Where(goqu.I("s.submodel_identifier").Eq(target), goqu.I("e.idshort_path").Eq("Reading"))
	var value string
	require.NoError(t, readRow(t, f.db, q, &value))
	return value
}
