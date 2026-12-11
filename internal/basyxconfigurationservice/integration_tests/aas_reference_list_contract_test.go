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
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const shellListRoute = "/shells/$reference"

func shellListRules() []map[string]any {
	rules := shellIdentifierRules()
	for _, rule := range rules {
		rule["OBJECTS"] = []any{map[string]string{"ROUTE": shellListRoute}}
	}
	named := elementReadTestRule("shellListNamed", shellListRoute)
	named["OBJECTS"] = []map[string]string{{"IDENTIFIABLE": `$aas("` + shellQueryIDs[1] + `")`}, {"IDENTIFIABLE": `$aas("` + shellQueryIDs[3] + `")`}}
	return append(rules, named)
}

type shellListCase struct {
	label, actor string
	filters      url.Values
	ids          []string
	next         string
}

func shellListCases(guarded bool) []shellListCase {
	ids := shellQueryIDs
	twin := []string{ids[1], ids[3]}
	asset := func(name, value string) string {
		b, _ := json.Marshal(map[string]string{"name": name, "value": value})
		return common.EncodeString(string(b))
	}
	cases := []shellListCase{
		{"first", "publicShellPage", nil, ids[:2], ids[2]},
		// session.sql contributes one additional independently readable Shell after D.
		{"next", "publicShellPage", url.Values{"cursor": {common.EncodeString(ids[2])}}, ids[2:], "urn:scope:test:aas"},
		{"readable external", "publicShellPage", url.Values{"cursor": {common.EncodeString(ids[2])}, "idShort": {"Twin"}}, ids[3:], ""},
		{"missing cursor", "publicShellPage", url.Values{"cursor": {common.EncodeString("urn:public:shell:absent")}}, []string{}, ""},
		{"idShort", "publicShellPage", url.Values{"idShort": {"Twin"}}, twin, ""},
		{"policy idShort", "shellTwins", nil, twin, ""},
		{"named Shells", "shellListNamed", nil, twin, ""},
		{"policy global ID", "shellGlobal", nil, ids[3:], ""},
		{"global asset", "publicShellPage", url.Values{"assetIds": {asset("globalAssetId", "urn:public:global:D")}}, ids[3:], ""},
		{"specific asset", "publicShellPage", url.Values{"assetIds": {asset("batch", "red")}}, ids[2:], ""},
		{"combined selectors", "publicShellPage", url.Values{"assetIds": {asset("batch", "red"), asset("globalAssetId", "urn:public:global:D")}, "idShort": {"Twin"}}, ids[3:], ""},
		{"multiple asset selectors", "publicShellPage", url.Values{"assetIds": {asset("batch", "red"), asset("globalAssetId", "urn:public:global:D")}}, ids[3:], ""},
		{"created inclusive", "publicShellPage", url.Values{"createdFrom": {"2026-01-02T03:04:05.000000210Z"}}, ids[2:], ""},
		{"fraction beyond nanoseconds", "publicShellPage", url.Values{"createdFrom": {"2026-01-02T03:04:05.0000003100000000000003Z"}}, []string{}, ""},
		{"updated inclusive", "publicShellPage", url.Values{"updatedFrom": {"2026-01-02T03:04:06.000000210Z"}}, ids[:2], ""},
		{"either timestamp", "publicShellPage", url.Values{"createdFrom": {"2026-01-02T03:04:05.000000310Z"}, "updatedFrom": {"2026-01-02T03:04:06.000000310Z"}}, []string{ids[0], ids[3]}, ""},
	}
	if guarded {
		cases = append(cases, shellListCase{"inaccessible cursor", "shellTwins", url.Values{"cursor": {common.EncodeString(ids[2])}}, []string{}, ""}, shellListCase{"absent for restricted reader", "shellTwins", url.Values{"cursor": {common.EncodeString("urn:missing")}}, []string{}, ""})
	}
	return cases
}
func shellListPath(filters url.Values) string { return shellListRoute + "?limit=2&" + filters.Encode() }
func assertShellListPage(t *testing.T, code int, body []byte, tag string, c shellListCase) {
	t.Helper()
	require.Equal(t, http.StatusOK, code, string(body))
	require.Empty(t, tag)
	result := make([]any, 0, len(c.ids))
	for _, id := range c.ids {
		result = append(result, map[string]any{"type": "ModelReference", "keys": []map[string]string{{"type": "AssetAdministrationShell", "value": id}}})
	}
	meta := map[string]string{}
	if c.next != "" {
		meta["cursor"] = common.EncodeString(c.next)
	}
	expected, err := json.Marshal(map[string]any{"result": result, "paging_metadata": meta})
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(body))
}
func verifyShellListProcesses(t *testing.T, api environmentReadClient) {
	t.Helper()
	for _, c := range shellListCases(true) {
		if c.actor == "publicShellPage" && c.label != "idShort" && c.label != "readable external" && c.label != "combined selectors" {
			continue
		}
		got := api.request(t, c.actor, http.MethodGet, shellListPath(c.filters), nil, "")
		assertShellListPage(t, got.Status, got.Body, got.Header.Get("ETag"), c)
	}
}
func TestScopedShellReferenceList(t *testing.T) {
	f := newFixture(t)
	storeShellIdentifierModels(t, f)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}})
	doc := shellRuleRepository(t, f.db)
	ordinary := shellReferenceRouter(t, f.db, doc, nil, false)
	for _, c := range shellListCases(false) {
		t.Run("legacy/"+c.label, func(t *testing.T) {
			resp := resourceRepresentationRequest(ctx, ordinary, c.actor, shellListPath(c.filters), "")
			assertShellListPage(t, resp.Code, resp.Body.Bytes(), resp.Header().Get("ETag"), c)
		})
	}
	cfg, _, _, _ := guardedReadFixtureAt(t, f, nil, true)
	ctx = common.ContextWithConfig(t.Context(), cfg)
	doc = shellRuleRepository(t, f.service(t, f.alpha, "alpha"))
	r, err := dbpolicy.OpenReader(ctx, cfg, "aasrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	guarded := shellReferenceRouter(t, f.service(t, f.alpha, "alpha"), doc, r, true)
	for _, c := range shellListCases(true) {
		t.Run("scoped/"+c.label, func(t *testing.T) {
			resp := resourceRepresentationRequest(ctx, guarded, c.actor, shellListPath(c.filters), "")
			assertShellListPage(t, resp.Code, resp.Body.Bytes(), resp.Header().Get("ETag"), c)
		})
	}
	verifyScopedShellListGrant(ctx, t, f, guarded)
	verifyShellListRole(ctx, t, f)
	lone := elementReadTestRule("publicShellPage", shellListRoute)
	lone["FORMULA"] = map[string]any{"$and": []any{lone["FORMULA"], queryFieldEquals("$aas#id", shellQueryIDs[1])}}
	updated, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{lone}}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(ctx, updated, "shell-list-rotation")
	require.NoError(t, err)
	for _, c := range []shellListCase{{actor: "publicShellPage", ids: shellQueryIDs[1:2]}, {actor: "publicShellPage", filters: url.Values{"cursor": {common.EncodeString(shellQueryIDs[2])}}, ids: []string{}}} {
		response := resourceRepresentationRequest(ctx, guarded, c.actor, shellListPath(c.filters), "")
		assertShellListPage(t, response.Code, response.Body.Bytes(), response.Header().Get("ETag"), c)
	}
	unsupported := elementReadTestRule("publicShellPage", shellListRoute)
	unsupported["FORMULA"] = map[string]any{"$and": []any{unsupported["FORMULA"], map[string]any{"$not": queryFieldEquals("$aas#id", shellQueryIDs[1])}}}
	rejected, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{unsupported}}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(ctx, rejected, "unsupported-shell-list-selection")
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FORMULA")
	previous := resourceRepresentationRequest(ctx, guarded, "publicShellPage", shellListPath(nil), "")
	assertShellListPage(t, previous.Code, previous.Body.Bytes(), previous.Header().Get("ETag"), shellListCase{ids: shellQueryIDs[1:2]})
}
func verifyScopedShellListGrant(ctx context.Context, t *testing.T, f *scopeFixture, router http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, router, "pageViewer")
	g := rebac.Grant{ObjectType: rebac.TypeAAS, Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "pageViewer"), SubjectIssuer: issuer, SubjectName: "pageViewer", CreatedBy: "reference-list-contract"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(shellQueryIDs[1])), &g.ObjectUUID))
	g.ObjectKey = rebac.ResourceKey(g.ObjectType, g.ObjectUUID)
	assertIDs := func(ids []string) {
		c := shellListCase{actor: "pageViewer", ids: ids}
		response := resourceRepresentationRequest(ctx, signed, c.actor, shellListPath(nil), "")
		assertShellListPage(t, response.Code, response.Body.Bytes(), response.Header().Get("ETag"), c)
	}
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	assertIDs([]string{})
	alpha := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, alpha, g))
	assertIDs(shellQueryIDs[1:2])
	tx, err := alpha.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, g))
	require.NoError(t, tx.Commit())
	assertIDs([]string{})
	g.ObjectKey, g.ObjectType, g.ObjectUUID, g.Relation = "repository:aas", rebac.TypeRepository, "", rebac.RelationAdmin
	require.True(t, insertGrant(t, alpha, g))
	c := shellListCases(false)[0]
	res := resourceRepresentationRequest(ctx, signed, "pageViewer", shellListPath(nil), "")
	assertShellListPage(t, res.Code, res.Body.Bytes(), res.Header().Get("ETag"), c)
}
func verifyShellListRole(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": shellListRoute, "limit": 2, "shellList": map[string]any{"idShort": "Twin"}, "claims": map[string]string{"sub": "publicShellPage"}, "subjectKeys": []string{}})
	var n int
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.list_shell_references")).Select(goqu.COUNT("*")), &n)
	require.Equal(t, 2, n)
	var exposed bool
	for _, helper := range []string{"resource_page_rules(jsonb,bigint,text)", "resource_page_seed(jsonb,text)"} {
		recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, "basyx_enforcement."+helper, "EXECUTE")), &exposed)
		require.False(t, exposed, helper)
	}
	for _, rel := range []string{"public.aas", "public.aas_payload", "public.asset_information", "public.specific_asset_id"} {
		recorderSQL(t, tx, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, rel, "SELECT")), &exposed)
		require.False(t, exposed)
	}
	for _, login := range []string{f.alpha, f.beta, f.reader} {
		recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", login, "basyx_enforcement.list_shell_references()", "EXECUTE")), &exposed)
		require.False(t, exposed, login)
	}
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.query_shell_ids")).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, q, args...)
	require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
}
