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
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	smcontroller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const clearanceCondition = `{"$ge":[{"$numCast":{"$attribute":{"CLAIM":"clearance"}}},{"$numVal":10}]}`
const claimFragmentPolicy = `{"AllAccessPermissionRules":{"rules":[{
 "ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},
 "OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$boolean":true},
 "FILTERLIST":[
 {"FRAGMENT":"$sme.C.Group.B#value","CONDITION":` + clearanceCondition + `},
 {"FRAGMENT":"$sme#idShort","CONDITION":{"$not":{"$eq":[{"$attribute":{"CLAIMPATH":"/identity/tier"}},{"$strVal":"private"}]}}},
 {"FRAGMENT":"$sme.C.Group.B#semanticId","CONDITION":{"$contains":[{"$attribute":{"CLAIMPATH":"/identity/roles"}},{"$strVal":"semantics"}]}}]
},{
 "ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},
 "OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"otherRule"}},{"$strVal":"on"}]}
}]}}`

func fragmentRequest(t *testing.T, cfg *common.Config, router http.Handler, claims auth.Claims, method, id, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := context.WithValue(common.ContextWithConfig(t.Context(), cfg), auth.ClaimsKey, claims)
	req := httptest.NewRequestWithContext(ctx, method, "/submodels/"+common.EncodeString(id)+"/submodel-elements/"+path, strings.NewReader(body))
	out := httptest.NewRecorder()
	router.ServeHTTP(out, req)
	return out
}

func TestClaimDependentFragmentsMatchRestrictedHTTPReads(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "representation_metadata"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "claim_fragment_list"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(claimFragmentPolicy), "claim-fragment")
	require.NoError(t, err)
	for _, tc := range []struct {
		name                    string
		claims                  auth.Claims
		value, label, semantics bool
	}{
		{"all", auth.Claims{"clearance": 12, "identity": map[string]any{"tier": "staff", "roles": []any{"semantics"}}}, true, true, true},
		{"mixed", auth.Claims{"clearance": 8, "identity": map[string]any{"tier": "staff", "roles": []any{"semantics"}}}, false, true, true},
		{"wrong numeric type", auth.Claims{"clearance": "12", "identity": map[string]any{"tier": "private", "roles": []any{"another"}}}, false, false, false},
		{"missing negated claim", auth.Claims{}, false, false, false},
		{"matching second rule", auth.Claims{"otherRule": "on"}, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.claims["sub"] = "reader"
			for _, path := range []string{"C", "C.Group.B", "List[0]"} {
				reference := fragmentRequest(t, cfg, legacy, tc.claims, http.MethodGet, collectionIdentifier, path, "")
				got := fragmentRequest(t, cfg, guarded, tc.claims, http.MethodGet, collectionIdentifier, path, "")
				require.Equal(t, http.StatusOK, reference.Code, reference.Body.String())
				require.Equal(t, reference.Code, got.Code, got.Body.String())
				require.JSONEq(t, reference.Body.String(), got.Body.String(), path)
				require.Equal(t, reference.Header().Get("ETag"), got.Header().Get("ETag"))
				if path != "List[0]" {
					require.Equal(t, tc.value, strings.Contains(got.Body.String(), "data-C.Group.B"))
				}
				if path == "C" {
					require.Contains(t, got.Body.String(), "data-C.Group.A")
					continue
				}
				var obj map[string]any
				require.NoError(t, json.Unmarshal(got.Body.Bytes(), &obj))
				if path == "List[0]" {
					require.Equal(t, tc.label, obj["idShort"] != nil)
				} else {
					require.Equal(t, "B", obj["idShort"], "a named collection member retains its required idShort")
					require.Equal(t, tc.semantics, obj["semanticId"] != nil)
				}
			}
		})
	}
	rowRelative := strings.Replace(claimFragmentPolicy, clearanceCondition, `{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Collections"}]}`, 1)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(rowRelative), "row-relative-fragment")
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")
}

func TestClaimDependentReadFragmentDoesNotConstrainPatch(t *testing.T) {
	mixed := strings.Replace(protectedMutationPolicy, `"RIGHTS":["UPDATE"]`, `"RIGHTS":["READ","UPDATE"]`, 1)
	mixed = strings.Replace(mixed, `"CONDITION":{"$boolean":false}`, `"CONDITION":`+clearanceCondition, 1)
	for _, guarded := range []bool{false, true} {
		label := "legacy"
		if guarded {
			label = "protected"
		}
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			cfg := &common.Config{PolicyEnforcementEnabled: guarded, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"}}
			db := f.db
			backend, err := smpersistence.NewSubmodelDatabaseFromPools(db, db, nil, "off")
			require.NoError(t, err)
			if guarded {
				key := f.installSigningKey(t, f.protected)
				scopes := f.split()
				scopes[0].ProtectedWriters = []string{f.protected}
				require.NoError(t, f.migrate(t, scopes...))
				db = f.service(t, f.alpha, "alpha")
				require.NoError(t, backend.SetProtectedWriter(normalProtectedWriter(t, f, cfg, key), cfg))
				backend.SetStrictControl(true)
			}
			element := seedProtectedMutation(t, f.db)
			routes := chi.NewRouter()
			repo, err := abacpolicy.NewRepository(db, "alpha", routes, "")
			require.NoError(t, err)
			routes.Use(auth.ABACMiddleware(auth.ABACSettings{Enabled: true, ModelProvider: repo}))
			service := smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend)
			for _, r := range smcontroller.NewSubmodelRepositoryAPIAPIController(service, "", "off").Routes() {
				routes.Method(r.Method, r.Pattern, backend.ProtectedRoute(r.Method, r.Pattern, r.HandlerFunc))
			}
			_, err = repo.ImportPolicyAndActivate(t.Context(), []byte(mixed), "mixed-read-update")
			require.NoError(t, err)
			actor := auth.Claims{"sub": "writer"}
			apply := func(value string) *httptest.ResponseRecorder {
				return fragmentRequest(t, cfg, routes, actor, http.MethodPatch, protectedMutationSM, protectedMutationPath+"/$value", value)
			}
			ok := apply(`"next"`)
			require.Equal(t, http.StatusNoContent, ok.Code, ok.Body.String())
			denied := apply(`"outside-formula"`)
			require.Equal(t, http.StatusInternalServerError, denied.Code, denied.Body.String())
			require.Contains(t, denied.Body.String(), "403 Denied")
			var stored string
			require.NoError(t, readRow(t, f.db, dialect.From("property_element").Select("value_text").Where(goqu.C("id").Eq(element)), &stored))
			require.Equal(t, "next", stored)
		})
	}
}
