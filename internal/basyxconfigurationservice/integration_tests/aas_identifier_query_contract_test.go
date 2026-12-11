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
	"strconv"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const shellQueryRoute = "/query/shells"

var shellQueryIDs = []string{"urn:public:shell:A", "urn:public:shell:B", "urn:public:shell:C", "urn:public:shell:D"}

func storeShellIdentifierModels(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, i := range []int{3, 1, 0, 2} {
		id := shellQueryIDs[i]
		name := "Single"
		if i%2 != 0 {
			name = "Twin"
		}
		asset := "urn:public:global:" + id[len(id)-1:]
		info := types.NewAssetInformation(types.AssetKindInstance)
		info.SetGlobalAssetID(&asset)
		colour := "green"
		if i >= 2 {
			colour = "red"
		}
		info.SetSpecificAssetIDs([]types.ISpecificAssetID{types.NewSpecificAssetID("batch", colour)})
		shell := types.NewAssetAdministrationShell(id, info)
		shell.SetIDShort(&name)
		admin := types.NewAdministrativeInformation()
		created := "2026-01-02T03:04:05.000000" + strconv.Itoa(i) + "10Z"
		if i == 3 {
			created = "2026-01-02T03:04:05.0000003100000000000002Z"
		}
		updated := "2026-01-02T03:04:06.000000" + strconv.Itoa(3-i) + "10Z"
		admin.SetCreatedAt(&created)
		admin.SetUpdatedAt(&updated)
		shell.SetAdministration(admin)
		persistShellFixture(t, f, shell)
	}
}

func shellIdentifierRules() []map[string]any {
	rules := []map[string]any{elementReadTestRule("publicShellPage", shellQueryRoute)}
	for _, item := range []struct{ actor, field, value string }{{"shellTwins", "$aas#idShort", "Twin"}, {"shellGlobal", "$aas#assetInformation.globalAssetId", "urn:public:global:D"}} {
		rule := elementReadTestRule(item.actor, shellQueryRoute)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(item.field, item.value)}}
		rules = append(rules, rule)
	}
	return rules
}

func shellQueryBody(t *testing.T, ids []string, name string) string {
	t.Helper()
	return resourceQueryBody(t, "$aas", ids, name)
}

type shellIdentifierCase struct {
	actor, name, cursor string
	requested, want     []string
	next                string
}

func checkShellIdentifierPages(t *testing.T, send func(string, string, string) (int, []byte), guarded bool) {
	t.Helper()
	ids := shellQueryIDs
	twins := []string{ids[1], ids[3]}
	cases := []shellIdentifierCase{
		{"publicShellPage", "", "", ids, ids[:2], ids[2]}, {"publicShellPage", "", ids[2], ids, ids[2:], ""},
		{"publicShellPage", "", ids[2], twins, ids[3:], ""}, {"publicShellPage", "", ids[2], ids[3:], ids[3:], ""},
		{"publicShellPage", "", "", []string{ids[1], ids[1]}, ids[1:2], ""}, {"publicShellPage", "Twin", "", ids, twins, ""},
		{"shellTwins", "", "", ids, twins, ""}, {"shellGlobal", "", "", ids, ids[3:], ""},
	}
	if guarded {
		cases = append(cases, shellIdentifierCase{"shellTwins", "", ids[2], ids, []string{}, ""}, shellIdentifierCase{"shellTwins", "", "urn:public:shell:absent", ids, []string{}, ""})
	}
	for _, c := range cases {
		status, body := send(c.actor, shellQueryBody(t, c.requested, c.name), c.cursor)
		assertIdentifierResponse(t, status, body, c.want, c.next)
	}
}

func TestScopedShellIdentifierPages(t *testing.T) {
	f := newFixture(t)
	storeShellIdentifierModels(t, f)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}})
	legacyDoc := shellRuleRepository(t, f.db)
	legacy := shellReferenceRouter(t, f.db, legacyDoc, nil, false)
	checkShellIdentifierPages(t, shellIdentifierRouter(ctx, legacy), false)

	cfg, _, _, _ := guardedReadFixtureAt(t, f, nil, true)
	ctx = common.ContextWithConfig(t.Context(), cfg)
	doc := shellRuleRepository(t, f.service(t, f.alpha, "alpha"))
	read, err := dbpolicy.OpenReader(ctx, cfg, "aasrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, read.Close()) })
	router := shellReferenceRouter(t, f.service(t, f.alpha, "alpha"), doc, read, true)
	send := shellIdentifierRouter(ctx, router)
	checkShellIdentifierPages(t, send, true)
	body := `{"$select":"id","$condition":{"$eq":[{"$field":"$aas#idShort"},{"$strVal":"Twin"}]}}`
	status, result := send("publicShellPage", body, "")
	require.Equal(t, http.StatusServiceUnavailable, status, string(result))
	checkShellIdentifierRoles(ctx, t, f)
	checkShellIdentifierGrants(ctx, t, f, router)
	rule := elementReadTestRule("publicShellPage", shellQueryRoute)
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aas#id", shellQueryIDs[1])}}
	updated, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(ctx, updated, "shell-query-rotation")
	require.NoError(t, err)
	status, result = send("publicShellPage", shellQueryBody(t, shellQueryIDs, ""), "")
	assertIdentifierResponse(t, status, result, shellQueryIDs[1:2], "")
	status, result = send("publicShellPage", shellQueryBody(t, shellQueryIDs, ""), shellQueryIDs[2])
	assertIdentifierResponse(t, status, result, []string{}, "")
}

func shellIdentifierRouter(ctx context.Context, router http.Handler) func(string, string, string) (int, []byte) {
	return func(actor, body, cursor string) (int, []byte) {
		res := postRepositoryIdentifierPage(ctx, router, shellQueryRoute, actor, body, cursor)
		return res.Code, res.Body.Bytes()
	}
}

func checkShellIdentifierRoles(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(shellQueryBody(t, shellQueryIDs, "")), &doc))
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "POST", "path": shellQueryRoute, "query": doc, "limit": 2, "claims": map[string]string{"sub": "shellTwins"}, "subjectKeys": []string{}})
	var count int
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.query_shell_ids")).Select(goqu.COUNT("*")), &count)
	require.Equal(t, 2, count)
	var private bool
	for _, control := range []string{f.alpha, f.beta, f.reader} {
		recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", control, "basyx_enforcement.query_shell_ids()", "EXECUTE")), &private)
		require.False(t, private, control)
	}
	recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.identifier_page_input(text)", "EXECUTE")), &private)
	require.False(t, private)
	for _, table := range []string{"public.aas", "public.aas_payload", "public.asset_information"} {
		recorderSQL(t, tx, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, table, "SELECT")), &private)
		require.False(t, private, table)
	}
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.query_submodel_ids")).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, q, args...)
	require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
}

func checkShellIdentifierGrants(ctx context.Context, t *testing.T, f *scopeFixture, router http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, router, "pageViewer")
	g := rebac.Grant{ObjectType: rebac.TypeAAS, Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "pageViewer"), SubjectIssuer: issuer, SubjectName: "pageViewer", CreatedBy: "shell-page-test"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(shellQueryIDs[1])), &g.ObjectUUID))
	g.ObjectKey = rebac.ResourceKey(g.ObjectType, g.ObjectUUID)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	send := shellIdentifierRouter(ctx, signed)
	body := shellQueryBody(t, shellQueryIDs, "")
	status, result := send("pageViewer", body, "")
	assertIdentifierResponse(t, status, result, []string{}, "")
	alpha := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, alpha, g))
	status, result = send("pageViewer", body, "")
	assertIdentifierResponse(t, status, result, shellQueryIDs[1:2], "")
	tx, err := alpha.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, g))
	require.NoError(t, tx.Commit())
	status, result = send("pageViewer", body, "")
	assertIdentifierResponse(t, status, result, []string{}, "")
}
