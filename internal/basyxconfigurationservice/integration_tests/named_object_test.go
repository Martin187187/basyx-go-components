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
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/stretchr/testify/require"
)

func TestNamedPolicyObjectsRestrictEachCollectionRow(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	const original = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},
		"OBJECTS":[{"IDENTIFIABLE":"$sm(\"model:A\")"},{"IDENTIFIABLE":"$sm(\"model:B\")"},{"IDENTIFIABLE":"$aas(\"model:D\")"}],
		"FORMULA":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]}}]}}`
	for _, tc := range []struct {
		name, policy string
		want         []string
	}{
		{"named models", original, []string{"model:A"}},
		{"unfiltered route in same rule", strings.Replace(original, `"OBJECTS":[`, `"OBJECTS":[{"ROUTE":"/query/submodels"},`, 1), []string{"model:A", "model:D"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(tc.policy), "named-objects")
			require.NoError(t, err)
			body := identifierQuery(t, "model:A", "model:B", "model:D")
			reference, candidate := postIdentifierPage(ctx, legacy, "reader", body, ""), postIdentifierPage(ctx, guarded, "reader", body, "")
			checkIdentifierPage(t, reference, tc.want, "")
			checkIdentifierPage(t, candidate, tc.want, "")
			require.JSONEq(t, reference.Body.String(), candidate.Body.String())
		})
	}
}

func TestNamedObjectFromExistingPolicyMatchesAnElementRead(t *testing.T) {
	const publicModel = "urn:fraunhofer:iese:dte:sm:nameplate:drivemotor-dm3000:001"
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	rename := func(from, to string) {
		t.Helper()
		q, args, err := dialect.Update("submodel").Set(goqu.Record{"submodel_identifier": to}).
			Where(goqu.C("submodel_identifier").Eq(from)).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	rename(collectionIdentifier, publicModel)
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	raw, err := os.ReadFile("../../../examples/BaSyxEntraIDExample/security_env/access-rules.json")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "entra-example")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	pathFor := func(id string) string { return "/submodels/" + common.EncodeString(id) + "/submodel-elements/C.First" }
	assertClaimReadParity(ctx, t, pathFor(publicModel), auth.Claims{}, http.StatusOK, legacy, guarded)
	assertClaimReadParity(ctx, t, pathFor(collectionIdentifier), auth.Claims{}, http.StatusForbidden, legacy, guarded)
	longID := strings.Repeat("Ü%/界.*", 16)
	selector, err := json.Marshal("$sm(" + strconv.Quote(longID) + ")")
	require.NoError(t, err)
	rule := `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"IDENTIFIABLE":` + string(selector) + `}],"FORMULA":{"$boolean":true}}]}}`
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(rule), "encoded-identifier")
	require.NoError(t, err)
	rename(publicModel, longID)
	assertClaimReadParity(ctx, t, pathFor(longID), auth.Claims{}, http.StatusOK, legacy, guarded)
	assertClaimReadParity(ctx, t, pathFor(longID+"x"), auth.Claims{}, http.StatusForbidden, legacy, guarded)
}

func TestNamedDescriptorSetsKeepTheirRouteAndField(t *testing.T) {
	f := newFixture(t)
	_, publisher, _, _ := guardedReadFixture(t, f)
	rule := `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},
		"OBJECTS":[{"DESCRIPTOR":"$aasdesc(\"shared\")"},{"DESCRIPTOR":"$smdesc(\"shared\")"},
			{"DESCRIPTOR":"$aasdesc(\"shell-only\")"},{"DESCRIPTOR":"$smdesc(\"42\")"}],"FORMULA":{"$boolean":true}}]}}`
	version, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(rule), "named-descriptors")
	require.NoError(t, err)
	for _, tc := range []struct {
		path, fields string
		match        bool
	}{
		{"/shell-descriptors/" + common.EncodeString("shared"), "{}", true},
		{"/submodel-descriptors/" + common.EncodeString("shared"), "{}", true},
		{"/shell-descriptors/" + common.EncodeString("shell-only") + "/submodel-descriptors", "{}", true},
		{"/submodel-descriptors/" + common.EncodeString("shell-only"), "{}", false},
		{"/shell-descriptors/" + common.EncodeString("42"), "{}", false},
		{"/query/submodel-descriptors", `{"$smdesc#id":"42"}`, true},
		{"/query/submodel-descriptors", `{"$smdesc#id":42}`, false},
		{"/query/submodel-descriptors", `{"$aasdesc#id":"42"}`, false},
		{"/bulk/shell-descriptors", `{"$aasdesc#id":"shell-only"}`, true},
	} {
		req, err := json.Marshal(map[string]any{"scope": "alpha", "path": tc.path, "claims": auth.Claims{}})
		require.NoError(t, err)
		match := goqu.Func("basyx_enforcement.matching_rule_filters", string(req), version.VersionID, tc.fields, "READ")
		var count int
		require.NoError(t, readRow(t, f.db, dialect.From(match).Select(goqu.COUNT("*")), &count))
		require.Equal(t, tc.match, count > 0, "%s %s", tc.path, tc.fields)
	}
}
