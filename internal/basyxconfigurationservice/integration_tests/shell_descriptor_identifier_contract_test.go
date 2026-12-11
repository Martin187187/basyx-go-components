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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

var shellDescriptorIDs = []string{"urn:registry:A", "urn:registry:B", "urn:registry:C", "urn:registry:D"}

const shellDescriptorSource = "urn:registry:source-shell"
const shellDescriptorSubjectField = "$aasdesc#specificAssetIds[].externalSubjectId.keys[].value"

func storeShellDescriptorModels(t *testing.T, f *scopeFixture) {
	t.Helper()
	endpoint := model.Endpoint{Interface: "AAS-3.0", ProtocolInformation: model.ProtocolInformation{Href: "https://assets.example.test/registry"}}
	for _, i := range []int{3, 1, 0, 2} {
		id := shellDescriptorIDs[i]
		short := []string{"First", "Twin", "Third", "Twin"}[i]
		descriptor := model.AssetAdministrationShellDescriptor{Id: id, IdShort: short, Endpoints: []model.Endpoint{endpoint}, AssetType: "Component", GlobalAssetId: "urn:registry:asset:" + short}
		if i >= 1 {
			asset := types.NewSpecificAssetID("part", "external-value")
			subject := "unrelated"
			if i != 2 {
				subject = "PUBLIC_READABLE"
			}
			asset.SetExternalSubjectID(types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, subject)}))
			descriptor.SpecificAssetIds = []types.ISpecificAssetID{types.NewSpecificAssetID("part", "PUBLIC_READABLE"), asset}
		}
		if i == 0 {
			descriptor.SubmodelDescriptors = []model.SubmodelDescriptor{{Id: shellDescriptorIDs[2], IdShort: "Embedded", Endpoints: []model.Endpoint{endpoint}}}
		}
		err := insertShellDescriptorFixture(common.ContextWithConfig(t.Context(), &common.Config{}), f.db, descriptor)
		require.NoError(t, err)
	}
	storeShellReferenceFixture(t, f, shellDescriptorSource, "RegistrySource")
}

func shellDescriptorRules() []map[string]any {
	route := auth.ShellDescriptorQueryPattern
	rules := []map[string]any{elementReadTestRule("registryAll", route), elementReadTestRule("registryMask", route, "$aasdesc#idShort"), elementReadTestRule("registryUnion", route, "$aasdesc#idShort")}
	for _, tc := range []struct{ actor, field, value string }{
		{"registryTwins", "$aasdesc#idShort", "Twin"}, {"registryGlobal", "$aasdesc#globalAssetId", "urn:registry:asset:Third"},
		{"registrySubject", shellDescriptorSubjectField, "PUBLIC_READABLE"},
		{"registryType", "$aasdesc#assetType", "Component"}, {"registryUnion", "$aasdesc#id", shellDescriptorIDs[1]},
	} {
		rule := elementReadTestRule(tc.actor, route)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(tc.field, tc.value)}}
		rules = append(rules, rule)
	}
	claimRule := elementReadTestRule("PUBLIC_READABLE", route)
	claimRule["FORMULA"] = map[string]any{"$and": []any{claimRule["FORMULA"], map[string]any{"$eq": []any{
		map[string]any{"$attribute": map[string]string{"CLAIM": "sub"}}, map[string]string{"$field": shellDescriptorSubjectField},
	}}}}
	return append(rules, claimRule, elementReadTestRule("registryList", auth.ShellDescriptorCollection))
}

func verifyShellSubjectPublication(t *testing.T, publisher *abacpolicy.Repository) {
	t.Helper()
	field := queryFieldEquals(shellDescriptorSubjectField, "PUBLIC_READABLE")
	for _, tc := range []struct {
		route, rejection string
		formula          any
	}{
		{auth.ShellDescriptorQueryPattern, "unsupported combination", map[string]any{"$and": []any{field, field}}},
		{auth.ShellDescriptorQueryPattern, "unsupported combination", map[string]any{"$not": field}},
		{"/submodels/*", "require a qualified", field},
	} {
		rule := elementReadTestRule("registrySubject", tc.route)
		rule["FORMULA"] = tc.formula
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
		require.NoError(t, err)
		_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "unsupported-subject-condition")
		require.ErrorContains(t, err, tc.rejection)
	}
}

func shellDescriptorRequest(t *testing.T, client environmentReadClient, actor string, selected []string, name, cursor string) (int, []byte) {
	t.Helper()
	path := auth.ShellDescriptorQueryPattern + "?limit=2"
	if cursor != "" {
		path += "&cursor=" + common.EncodeString(cursor)
	}
	response := client.request(t, actor, http.MethodPost, path, []byte(resourceQueryBody(t, "$aasdesc", selected, name)), "")
	return response.Status, response.Body
}

func verifyShellDescriptorQueries(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	ids := shellDescriptorIDs
	for _, client := range clients {
		for _, tc := range []shellIdentifierCase{
			{"registryAll", "", "", ids, ids[:2], ids[2]},
			{"registryAll", "", ids[2], ids, ids[2:], ""},
			{"registryAll", "Twin", ids[2], ids[3:], ids[3:], ""},
			{"registryTwins", "", "", ids, []string{ids[1], ids[3]}, ""},
			{"registryTwins", "", ids[2], ids, []string{}, ""},
			{"registryTwins", "", "urn:registry:missing", ids, []string{}, ""},
			{"registryGlobal", "", "", ids, ids[2:3], ""},
			{"registrySubject", "", "", ids, []string{ids[1], ids[3]}, ""},
			{"PUBLIC_READABLE", "", "", ids, []string{ids[1], ids[3]}, ""},
			{"registrySubject", "Twin", ids[1], ids[3:], ids[3:], ""},
			{"registrySubject", "", ids[2], ids, []string{}, ""},
			{"registrySubject", "", "urn:registry:missing", ids, []string{}, ""},
			{"registryType", "", "", ids, ids[:2], ids[2]},
			{"registryMask", "", "", ids, ids[:2], ids[2]},
			{"registryMask", "Twin", "", ids, []string{}, ""},
			{"registryUnion", "Twin", "", ids, ids[1:2], ""},
		} {
			status, body := shellDescriptorRequest(t, client, tc.actor, tc.requested, tc.name, tc.cursor)
			assertIdentifierResponse(t, status, body, tc.want, tc.next)
		}
		unsupported := client.request(t, "registryAll", http.MethodPost, auth.ShellDescriptorQueryPattern, []byte(`{"$condition":{"$boolean":true}}`), "")
		require.Equal(t, http.StatusServiceUnavailable, unsupported.Status, string(unsupported.Body))
	}
}

func verifyShellDescriptorRelationships(t *testing.T, f *scopeFixture, issuer string, dtr environmentReadClient, clients ...environmentReadClient) {
	t.Helper()
	assertDTRDescriptorPageSelectors(t, dtr)
	ids := shellDescriptorIDs
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	const actor = "registryRelationship"
	verify := func(visible bool) {
		t.Helper()
		want := []string{}
		if visible {
			want = ids[2:3]
		}
		for _, client := range clients {
			point := client.request(t, actor, http.MethodGet, "/shell-descriptors/"+common.EncodeString(ids[2]), nil, "")
			if visible {
				require.Equal(t, http.StatusOK, point.Status, string(point.Body))
			} else {
				require.Equal(t, http.StatusForbidden, point.Status, string(point.Body))
			}
			status, body := shellDescriptorRequest(t, client, actor, ids, "", "")
			assertIdentifierResponse(t, status, body, want, "")
			sc := client.request(t, actor, http.MethodGet, auth.ShellDescriptorCollection+"?limit=2", nil, "")
			require.Equal(t, http.StatusOK, sc.Status, string(sc.Body))
			documents := assertShellDescriptorPage(t, sc.Body, want, "")
			if visible {
				require.Equal(t, "Third", documents[0]["idShort"])
			}
		}
		point := dtr.request(t, actor, http.MethodGet, "/shell-descriptors/"+common.EncodeString(ids[2]), nil, "")
		require.Equal(t, http.StatusForbidden, point.Status, string(point.Body))
		status, _ := shellDescriptorRequest(t, dtr, actor, ids, "", "")
		require.Equal(t, http.StatusForbidden, status)
		denied := dtr.request(t, actor, http.MethodGet, auth.ShellDescriptorCollection+"?limit=2", nil, "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	}
	share := func(db *sql.DB, kind, uid string) rebac.Grant {
		t.Helper()
		g := grant(rebac.ResourceKey(kind, uid))
		g.SubjectIssuer, g.SubjectName, g.Relation = issuer, actor, "viewer"
		g.SubjectKey = rebac.UserKey(issuer, actor)
		require.True(t, insertGrant(t, db, g))
		return g
	}
	owner := func(table string) string {
		t.Helper()
		var uid string
		q := dialect.From(table).Join(goqu.T("descriptor"), goqu.On(goqu.I(table+".descriptor_id").Eq(goqu.I("descriptor.id")))).
			Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I(table + ".id").Eq(ids[2]))
		require.NoError(t, readRow(t, f.db, q, &uid))
		return uid
	}
	target := owner("aas_descriptor")
	share(beta, rebac.TypeAASDescriptor, target)
	share(alpha, rebac.TypeSubmodelDescriptor, owner("submodel_descriptor"))
	verify(false)
	direct := share(alpha, rebac.TypeAASDescriptor, target)
	verify(true)
	removeTestGrant(t, alpha, direct)
	verify(false)
	var source string
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(shellDescriptorSource)), &source))
	grantSource := share(alpha, rebac.TypeAAS, source)
	relation := dialect.Insert("rebac_derivation").Rows(goqu.Record{"object_type": "aas_descriptor", "object_uuid": target, "source_type": "aas", "source_uuid": source})
	query, args, err := relation.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = beta.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	verify(false)
	_, err = alpha.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	verify(true)
	removeTestGrant(t, alpha, grantSource)
	verify(false)
	share(alpha, rebac.TypeAAS, source)
	deletion, args, err := dialect.Delete("aas").Where(goqu.C("aas_id").Eq(shellDescriptorSource)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), deletion, args...)
	require.NoError(t, err)
	verify(false)
}

func checkShellDescriptorBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(resourceQueryBody(t, "$aasdesc", shellDescriptorIDs, "")), &doc))
	tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "POST", "path": auth.ShellDescriptorQueryPattern, "query": doc, "limit": 2, "claims": map[string]string{"sub": "registryGlobal"}, "subjectKeys": []string{}})
	var result string
	recorderSQL(t, tx, dialect.Select(goqu.Func("basyx_enforcement.query_shell_descriptor_ids")), &result)
	require.Equal(t, shellDescriptorIDs[2], result)
	query, args, err := dialect.Select(goqu.Func("basyx_enforcement.query_submodel_descriptor_ids")).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), query, args...)
	require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
	assertPageBindingMismatch(t, f, key)
}

func assertPageBindingMismatch(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	for _, tc := range []struct {
		method, path string
		marker       bool
	}{
		{"POST", auth.ShellDescriptorQueryPattern, true},
		{"GET", "/shell-descriptors/" + common.EncodeString(shellDescriptorIDs[0]), true},
		{"GET", auth.ShellDescriptorCollection, false},
	} {
		tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": tc.method, "path": tc.path, "identifier": "", "elementPath": "", "limit": 1, "shellDescriptorPage": tc.marker, "claims": map[string]string{"sub": "registryGlobal"}, "subjectKeys": []string{}})
		query, args, err := dialect.From(goqu.Func("basyx_enforcement.read_shell_descriptor_page")).Select("document").ToSQL()
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), query, args...)
		require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
		require.NoError(t, tx.Rollback())
	}
}

func verifyShellDescriptorProfile(t *testing.T, f *scopeFixture, env []string) {
	t.Helper()
	for _, role := range []string{f.reader, f.protected} {
		db := f.service(t, role, "alpha")
		for _, relation := range []string{"descriptor", "aas_descriptor", "submodel_descriptor", "descriptor_payload", "specific_asset_id", "specific_asset_id_external_subject_id_reference_key"} {
			var allowed bool
			require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_any_column_privilege", "public."+relation, "SELECT,INSERT,UPDATE,REFERENCES")), &allowed))
			require.False(t, allowed, role+" "+relation)
		}
		var allowed bool
		require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement.query_shell_descriptor_ids()", "EXECUTE")), &allowed))
		require.Equal(t, role == f.protected, allowed)
		require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement.read_shell_descriptor_page()", "EXECUTE")), &allowed))
		require.Equal(t, role == f.protected, allowed)
		for _, function := range []string{
			"shell_descriptor_document(bigint,jsonb[],boolean,jsonb)",
			"descriptor_matched_assets(bigint,jsonb[],jsonb,bigint)",
			"descriptor_read_grant(name,text[],text,uuid)",
		} {
			require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement."+function, "EXECUTE")), &allowed))
			require.False(t, allowed, role+" "+function)
		}
	}
	for _, tc := range []struct{ service, setting, expected string }{
		{"digitaltwinregistryservice", "GENERAL_ENABLECUSTOMMIDDLEWAREHEADERINJECTION=true", "DTR-ENFORCEMENT-CLAIMS"},
		{"aasregistryservice", "POSTGRES_DSN=" + policyProcessDSN(f, f.alpha), "AASREG-ENFORCEMENT-CONTROLLER"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		cmd := exec.CommandContext(ctx, processBinary(t, tc.service)) // #nosec G204 -- Both service names are fixed and built from this checkout.
		cmd.Env = append(append(os.Environ(), env...), tc.setting)
		output, err := cmd.CombinedOutput()
		cancel()
		require.Error(t, err, tc.service)
		require.Contains(t, string(output), tc.expected)
	}
}

func assertDTRDescriptorPageSelectors(t *testing.T, dtr environmentReadClient) {
	t.Helper()
	const actor = "registryList"
	first := dtr.request(t, actor, http.MethodGet, auth.ShellDescriptorCollection+"?limit=1&cursor="+common.EncodeString(shellDescriptorIDs[0]), nil, "")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	documents := assertShellDescriptorPage(t, first.Body, shellDescriptorIDs[:1], shellDescriptorIDs[1])
	require.NotEmpty(t, documents[0]["createdAt"])
	headers := map[string]string{
		"Authorization": "Bearer " + dtr.issue(actor, "environment-read", time.Now().Add(time.Hour)),
		"If-Match":      `"stale"`,
	}
	invalid := testenv.DoHTTP(t, http.MethodGet, dtr.base+auth.ShellDescriptorCollection+"?createdAfter=invalid", nil, headers)
	require.Equal(t, http.StatusBadRequest, invalid.Status, string(invalid.Body))
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"?createdAfter=2999-01-01T00:00:00Z", http.StatusOK},
		{"?createdAfter=invalid", http.StatusBadRequest},
	} {
		result := dtr.request(t, actor, http.MethodGet, auth.ShellDescriptorCollection+tc.query, nil, "")
		require.Equal(t, tc.status, result.Status, string(result.Body))
		require.NotContains(t, string(result.Body), shellDescriptorIDs[0])
	}
}
