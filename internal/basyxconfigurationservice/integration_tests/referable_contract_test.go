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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/stretchr/testify/require"
)

func TestPublishedReferablePolicyKeepsElementSubtreesDistinct(t *testing.T) {
	f := newFixture(t)
	const identifier = "urn:uuid:design-example-001"
	for _, id := range []string{identifier, identifier + ":other"} {
		raw := metadataFixture(t, id)
		property := func(name string) map[string]any {
			return map[string]any{"modelType": "Property", "idShort": name, "valueType": "xs:string", "value": name}
		}
		raw["submodelElements"] = []any{
			property("GearRatio"),
			map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Group", "value": []any{property("Allowed"), property("AllowedExtra")}},
			map[string]any{"modelType": "SubmodelElementCollection", "idShort": "OtherGroup", "value": []any{property("Second"), property("Allowed")}},
		}
		model, err := jsonization.SubmodelFromJsonable(raw)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
	cfg, publisher, normal, guarded := guardedReadFixture(t, f)
	file, err := os.ReadFile("../../submodelrepository/integration_tests/element_access_filtering/security_env/access-rules.json")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), file, "referable-file")
	require.NoError(t, err)
	check := func(resource, path, actor string, allowed bool) {
		t.Helper()
		claims := auth.Claims{"sub": "reader", "role": []any{"view_digital_twin"}, "Edc-Bpn": actor}
		ctx := context.WithValue(common.ContextWithConfig(t.Context(), cfg), auth.ClaimsKey, claims)
		call := func(handler http.Handler) *httptest.ResponseRecorder {
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, httptest.NewRequestWithContext(ctx, http.MethodGet, "/submodels/"+common.EncodeString(resource)+"/submodel-elements/"+path, nil))
			return res
		}
		left, right := call(normal), call(guarded)
		if allowed {
			require.Equal(t, http.StatusOK, left.Code, left.Body.String())
		} else {
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, left.Code)
		}
		require.Equal(t, left.Code, right.Code, right.Body.String())
		requireHTTPBodyParity(t, left, right)
		require.Equal(t, left.Header().Get("ETag"), right.Header().Get("ETag"))
	}
	check(identifier, "GearRatio", "BPNL00000003AZQP", true)
	check(identifier, "Group.Allowed/$value", "NESTED_FIRST", true)
	check(identifier, "Group.AllowedExtra", "NESTED_FIRST", false)
	check(identifier, "OtherGroup.Allowed", "NESTED_FIRST", false)
	check(identifier, "OtherGroup.Second", "NESTED_BOTH", true)
	check(identifier, "Group.Allowed", "NESTED_BOTH", true)
	check(identifier+":other", "Group.Allowed", "NESTED_BOTH", false)

	publish := func(selector string) {
		t.Helper()
		object, err := json.Marshal(map[string]string{"REFERABLE": selector})
		require.NoError(t, err)
		body := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[` + string(object) + `],"FORMULA":{"$boolean":true}}]}}`)
		_, err = publisher.ImportPolicyAndActivate(t.Context(), body, "referable-tree")
		require.NoError(t, err)
	}
	publish(`$sme("` + identifier + `").Group`)
	check(identifier, "Group", "reader", true)
	check(identifier, "Group.Allowed/$value", "reader", true)
	check(identifier, "Group.AllowedExtra", "reader", true)
	check(identifier, "OtherGroup.Allowed", "reader", false)
	check(identifier+":other", "Group.Allowed", "reader", false)
	publish(`$sme("*").Group.Allowed`)
	check(identifier+":other", "Group.Allowed", "reader", true)
	check(identifier+":other", "OtherGroup.Allowed", "reader", false)

	requireReferableRowCoverage(t, f, identifier)
}

func requireReferableRowCoverage(t *testing.T, f *scopeFixture, id string) {
	t.Helper()
	for _, tc := range []struct {
		path, selected string
		allowed        bool
	}{
		{"Group.Allowed", "Group", true}, {"Group.Allowed", "Group.Allowed", true},
		{"Group.AllowedExtra", "Group.Allowed", false}, {"OtherGroup.Allowed", "Group", false},
		{"Group.Allowed", "Missing", false},
	} {
		fields := goqu.Func("jsonb_build_object", goqu.Cast(goqu.V("submodel_id"), "text"), goqu.C("id"),
			goqu.Cast(goqu.V("element_path"), "text"), goqu.Cast(goqu.V(tc.path), "text"))
		selected := goqu.Func("jsonb_build_object", goqu.Cast(goqu.V(tc.selected), "text"), goqu.Cast(goqu.V(true), "boolean"))
		ds := dialect.From("public.submodel").Select(goqu.Func("basyx_enforcement.referable_row_visible", selected, fields)).
			Where(goqu.C("submodel_identifier").Eq(id))
		var allowed bool
		require.NoError(t, readRow(t, f.db, ds, &allowed))
		require.Equal(t, tc.allowed, allowed, tc)
	}
}
