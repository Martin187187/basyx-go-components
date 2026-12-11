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
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	smcontroller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const createPolicy = `{"AllAccessPermissionRules":{"rules":[{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels"}],
	"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"creator"}]},{"$eq":[{"$field":"$sme.Reading#value"},{"$strVal":"visible"}]}]},
	"FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"readers-only"}]}}
},{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels"}],
	"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"nested-creator"}]},{"$eq":[{"$field":"$sme.Container.Data.Reading#value"},{"$strVal":"nested"}]}]},
	"FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}}
},{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels"}],
	"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"list-creator"}]},{"$eq":[{"$field":"$sme#value"},{"$strVal":"visible"}]}]},
	"FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}}
},{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels"}],
	"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"semantic-creator"}]},
		{"$eq":[{"$field":"$sm#semanticId.keys[].value"},{"$strVal":"Field"}]},
		{"$eq":[{"$field":"$sm#supplementalSemanticIds[].keys[].value"},{"$strVal":"urn:test:extra:2"}]}]},
	"FILTER":{"FRAGMENT":"$sm#semanticId","CONDITION":{"$boolean":false}}
},{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels"}],
	"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"unrestricted"}]}
},{
	"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["DELETE"],"ACCESS":"ALLOW"},
	"OBJECTS":[{"ROUTE":"/submodels/*"}],
	"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"eraser"}]},{"$eq":[{"$field":"$sme.Reading#value"},{"$strVal":"visible"}]}]},
	"FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}}
}]}}`

func TestProtectedSubmodelCreate(t *testing.T) {
	for _, profile := range []struct {
		name      string
		protected bool
	}{{"legacy", false}, {"scoped protected", true}} {
		t.Run(profile.name, func(t *testing.T) {
			f := newFixture(t)
			cfg := &common.Config{PolicyEnforcementEnabled: profile.protected, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"}}
			backend, err := sm.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
			require.NoError(t, err)
			writerDB := f.db
			if profile.protected {
				key := f.installSigningKey(t, f.protected)
				scopes := f.split()
				scopes[0].ProtectedWriters = []string{f.protected}
				require.NoError(t, f.migrate(t, scopes...))
				checkBoundedCreateForeignKeys(t, f)
				writerDB = f.service(t, f.alpha, "alpha")
				writer := normalProtectedWriter(t, f, cfg, key)
				registry := *cfg
				registry.General.SubmodelRegistryIntegration = true
				require.ErrorContains(t, backend.SetProtectedWriter(writer, &registry), "SMREPO-PROTECTEDCREATE-REGISTRYSYNC")
				relationships := *cfg
				relationships.ReBAC.Enabled = true
				ownershipWriter := normalProtectedWriter(t, f, &relationships, key)
				_, err = ownershipWriter.CreateResource(t.Context(), "/submodels", "urn:test:create:owner", "")
				require.ErrorContains(t, err, "DBPOLICY-LOGIN-IDENTITY")
				require.NoError(t, backend.SetProtectedWriter(writer, cfg))
			}
			router := normalCreateRouter(t, cfg, writerDB, backend)
			apply := func(id, subject, value, noneMatch string) *httptest.ResponseRecorder {
				return requestCreate(t, router, cfg, createBody(t, id, value), subject, noneMatch)
			}
			checkEmptyCreates(t, router, cfg, f.db)
			checkNestedCreates(t, router, cfg, backend, f.db)
			checkRootMetadataCreate(t, router, cfg, backend, f)
			checkListCreate(t, router, cfg, backend, f.db)
			const valid = "urn:test:create:valid"
			first := apply(valid, "creator", "visible", "")
			require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
			require.JSONEq(t, string(createBody(t, valid, "visible")), first.Body.String())
			version, exists := testenv.ResourceRevision(t, f.db, "submodel", valid)
			require.True(t, exists)
			require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodel, valid), version), first.Header().Get("ETag"))
			read, err := backend.GetSubmodelByID(common.ContextWithConfig(t.Context(), &common.Config{}), valid, "deep", false, true)
			require.NoError(t, err)
			full, err := jsonization.ToJsonable(read)
			require.NoError(t, err)
			saved, err := json.Marshal(full)
			require.NoError(t, err)
			require.JSONEq(t, first.Body.String(), string(saved))
			require.Equal(t, http.StatusConflict, apply(valid, "creator", "blocked", "").Code)
			const hidden = "urn:test:create:hidden"
			require.Equal(t, http.StatusCreated, apply(hidden, "unrestricted", "blocked", "").Code)
			beforeDenied := createdTableCounts(t, f.db)
			hiddenVersion, exists := testenv.ResourceRevision(t, f.db, "submodel", hidden)
			require.True(t, exists)
			require.Equal(t, http.StatusForbidden, apply(hidden, "creator", "visible", "").Code)
			const missing = "urn:test:create:missing"
			require.Equal(t, http.StatusForbidden, apply(missing, "creator", "blocked", "").Code)
			require.Equal(t, http.StatusForbidden, apply(missing, "viewer", "visible", "").Code)
			require.Equal(t, http.StatusPreconditionFailed, apply(missing, "creator", "visible", "*").Code)
			require.Zero(t, countCreatedRows(t, f.db, missing))
			_, exists = testenv.ResourceRevision(t, f.db, "submodel", missing)
			require.False(t, exists)
			if profile.protected {
				checkUnsupportedCreate(t, router, cfg, f.db)
			}
			require.Equal(t, beforeDenied, createdTableCounts(t, f.db))
			unchanged, exists := testenv.ResourceRevision(t, f.db, "submodel", hidden)
			require.True(t, exists)
			require.Equal(t, hiddenVersion, unchanged)
			unchanged, exists = testenv.ResourceRevision(t, f.db, "submodel", valid)
			require.True(t, exists)
			require.Equal(t, version, unchanged)
			const contested = "urn:test:create:concurrent"
			var wg sync.WaitGroup
			statuses := make([]int, 2)
			for i := range statuses {
				wg.Go(func() { statuses[i] = apply(contested, "creator", "visible", "").Code })
			}
			wg.Wait()
			require.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, statuses)
			require.Equal(t, 1, countCreatedRows(t, f.db, contested))
		})
	}
}

func checkBoundedCreateForeignKeys(t *testing.T, f *scopeFixture) {
	t.Helper()
	var directAccess bool
	hasAccess := goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.insert_created_elements(bigint,jsonb)", "EXECUTE")
	require.NoError(t, readRow(t, f.db, dialect.Select(hasAccess), &directAccess))
	require.False(t, directAccess)
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, f.executeFixture(t.Context(), tx, "bounded-create-foreign-keys"))
}

func normalCreateRouter(t *testing.T, cfg *common.Config, db *sql.DB, backend *sm.SubmodelDatabase) *chi.Mux {
	t.Helper()
	router := chi.NewRouter()
	publisher, err := abacpolicy.NewRepository(db, "alpha", router, "")
	require.NoError(t, err)
	settings := auth.ABACSettings{Enabled: true, ModelProvider: publisher}
	if cfg.ReBAC.Enabled {
		runtime := rebac.Runtime{Coordinator: rebac.NewCoordinator(db, cfg.ReBAC, nil)}
		runtime.SetGuardedAdmission(http.MethodPost, "/submodels", backend.CreateAdmission())
		runtime.SetGuardedAdmission(http.MethodDelete, "/submodels/{submodelIdentifier}", backend.DeleteAdmission())
		runtime.Coordinator.MarkReady()
		settings.ReBAC = runtime.Coordinator
	}
	router.Use(auth.ABACMiddleware(settings))
	guard := common.NewConditionalGuard(cfg)
	service := smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend)
	for _, route := range smcontroller.NewSubmodelRepositoryAPIAPIController(service, "", "off").Routes() {
		router.Method(route.Method, route.Pattern, guard.Wrap(route.Pattern, route.HandlerFunc))
	}
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(createPolicy), "integration-test")
	require.NoError(t, err)
	return router
}

func createBody(t *testing.T, id, value string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"modelType": "Submodel", "id": id, "idShort": "Sample", "category": "VARIABLE", "submodelElements": []any{
		map[string]any{"modelType": "Property", "idShort": "Reading", "valueType": "xs:string", "value": value},
		map[string]any{"modelType": "Property", "idShort": "Sibling", "valueType": "xs:string", "value": "visible"},
	}})
	require.NoError(t, err)
	return body
}

func countCreatedRows(t *testing.T, db *sql.DB, id string) int {
	t.Helper()
	var count int
	require.NoError(t, readRow(t, db, dialect.From("submodel").Select(goqu.COUNT("*")).Where(goqu.C("submodel_identifier").Eq(id)), &count))
	return count
}

func requestCreate(t *testing.T, router http.Handler, cfg *common.Config, body []byte, subject, noneMatch string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := context.WithValue(common.ContextWithConfig(t.Context(), cfg), auth.ClaimsKey, auth.Claims{"sub": subject})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/submodels", bytes.NewReader(body))
	if noneMatch != "" {
		req.Header.Set("If-None-Match", noneMatch)
	}
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	return res
}

func checkUnsupportedCreate(t *testing.T, router http.Handler, cfg *common.Config, db *sql.DB) {
	t.Helper()
	const id = "urn:test:create:unsupported"
	body := []byte(`{"modelType":"Submodel","id":"urn:test:create:unsupported","submodelElements":[{"modelType":"Range","idShort":"Temperature","valueType":"xs:double","min":"15","max":"25"}]}`)
	res := requestCreate(t, router, cfg, body, "unrestricted", "")
	require.Equal(t, http.StatusBadRequest, res.Code, res.Body.String())
	require.Zero(t, countCreatedRows(t, db, id))
	_, exists := testenv.ResourceRevision(t, db, "submodel", id)
	require.False(t, exists)
	nested := []byte(`{"modelType":"Submodel","id":"urn:test:create:unsupported","submodelElements":[{"modelType":"SubmodelElementCollection","idShort":"Group","value":[{"modelType":"Property","idShort":"Reading","valueType":"xs:double","value":"1.0"}]}]}`)
	before := createdTableCounts(t, db)
	res = requestCreate(t, router, cfg, nested, "unrestricted", "")
	require.Equal(t, http.StatusBadRequest, res.Code, res.Body.String())
	require.Equal(t, before, createdTableCounts(t, db))
}

func createdTableCounts(t *testing.T, db *sql.DB) map[string]int {
	t.Helper()
	counts := make(map[string]int)
	for _, name := range []string{"submodel", "submodel_payload", "submodel_element", "property_element", "submodel_element_collection", "submodel_element_list", "resource_revision"} {
		var count int
		require.NoError(t, readRow(t, db, dialect.From(name).Select(goqu.COUNT("*")), &count))
		counts[name] = count
	}
	return counts
}

func readCreatedSubmodel(t *testing.T, backend *sm.SubmodelDatabase, id string) map[string]any {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	resource, err := backend.GetSubmodelByID(ctx, id, "deep", false, true)
	require.NoError(t, err)
	full, err := jsonization.ToJsonable(resource)
	require.NoError(t, err)
	return full
}

func checkNestedCreates(t *testing.T, router http.Handler, cfg *common.Config, backend *sm.SubmodelDatabase, db *sql.DB) {
	t.Helper()
	const id = "urn:test:create:collections"
	body := []byte(`{"modelType":"Submodel","id":"urn:test:create:collections","submodelElements":[
		{"modelType":"SubmodelElementCollection","idShort":"Container","category":"Test","value":[
			{"modelType":"SubmodelElementCollection","idShort":"Data","value":[
				{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"nested"}]},
			{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"sibling"}]},
		{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"visible"}]}`)
	result := requestCreate(t, router, cfg, body, "nested-creator", "")
	require.Equal(t, http.StatusCreated, result.Code, result.Body.String())
	require.JSONEq(t, string(body), result.Body.String())
	full := readCreatedSubmodel(t, backend, id)
	saved, err := json.Marshal(full)
	require.NoError(t, err)
	require.JSONEq(t, string(body), string(saved))
	require.Equal(t, http.StatusConflict, requestCreate(t, router, cfg, body, "nested-creator", "").Code)
	const blocked = "urn:test:create:collections-denied"
	denied := bytes.ReplaceAll(bytes.ReplaceAll(body, []byte(id), []byte(blocked)), []byte(`"nested"`), []byte(`"hidden"`))
	counts := createdTableCounts(t, db)
	require.Equal(t, http.StatusForbidden, requestCreate(t, router, cfg, denied, "nested-creator", "").Code)
	require.Equal(t, counts, createdTableCounts(t, db))
	require.Zero(t, countCreatedRows(t, db, blocked))
}

func checkListCreate(t *testing.T, router http.Handler, cfg *common.Config, backend *sm.SubmodelDatabase, db *sql.DB) {
	t.Helper()
	const id = "urn:test:create:lists"
	body := []byte(`{"modelType":"Submodel","id":"urn:test:create:lists","submodelElements":[
		{"modelType":"SubmodelElementList","idShort":"Groups","typeValueListElement":"SubmodelElementCollection","value":[
			{"modelType":"SubmodelElementCollection","value":[
				{"modelType":"SubmodelElementList","idShort":"Readings","typeValueListElement":"Property","orderRelevant":false,
				 "valueTypeListElement":"xs:string","semanticIdListElement":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:test:reading"}]},
				 "value":[{"modelType":"Property","valueType":"xs:string","value":"visible"},{"modelType":"Property","valueType":"xs:string","value":"second"}]}]}]},
		{"modelType":"SubmodelElementList","idShort":"Empty","typeValueListElement":"SubmodelElementList"}
	]}`)
	res := requestCreate(t, router, cfg, body, "list-creator", "")
	require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
	require.JSONEq(t, string(body), res.Body.String())
	full := readCreatedSubmodel(t, backend, id)
	var expected map[string]any
	require.NoError(t, json.Unmarshal(body, &expected))
	// The deep read orders named root elements by idShort. List members keep their positions.
	roots := expected["submodelElements"].([]any)
	roots[0], roots[1] = roots[1], roots[0]
	want, err := json.Marshal(expected)
	require.NoError(t, err)
	got, err := json.Marshal(full)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))
	var paths []string
	query, args, err := dialect.From(goqu.T("submodel_element").As("e")).Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("s.id").Eq(goqu.I("e.submodel_id")))).
		Select(goqu.I("e.idshort_path")).Where(goqu.I("s.submodel_identifier").Eq(id)).Order(goqu.I("e.idshort_path").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var path string
		require.NoError(t, rows.Scan(&path))
		paths = append(paths, path)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"Empty", "Groups", "Groups[0]", "Groups[0].Readings", "Groups[0].Readings[0]", "Groups[0].Readings[1]"}, paths)
	body = bytes.ReplaceAll(bytes.ReplaceAll(body, []byte(id), []byte(id+"-denied")), []byte(`"visible"`), []byte(`"hidden"`))
	before := createdTableCounts(t, db)
	require.Equal(t, http.StatusForbidden, requestCreate(t, router, cfg, body, "list-creator", "").Code)
	require.Equal(t, before, createdTableCounts(t, db))
}

func checkEmptyCreates(t *testing.T, router http.Handler, cfg *common.Config, db *sql.DB) {
	t.Helper()
	for _, shape := range []struct {
		id   string
		body map[string]any
	}{
		{"urn:test:create:id-only", map[string]any{"modelType": "Submodel"}},
		{"urn:test:create:empty", map[string]any{"modelType": "Submodel", "submodelElements": []any{}}},
	} {
		shape.body["id"] = shape.id
		body, err := json.Marshal(shape.body)
		require.NoError(t, err)
		res := requestCreate(t, router, cfg, body, "unrestricted", "")
		require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
		require.JSONEq(t, string(body), res.Body.String())
		require.Equal(t, 1, countCreatedRows(t, db, shape.id))
		revision, exists := testenv.ResourceRevision(t, db, "submodel", shape.id)
		require.True(t, exists)
		require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodel, shape.id), revision), res.Header().Get("ETag"))
	}
}

func checkRootMetadataCreate(t *testing.T, router http.Handler, cfg *common.Config, backend *sm.SubmodelDatabase, f *scopeFixture) {
	t.Helper()
	const id = "urn:test:create:rich-metadata"
	seedRootMetadata(t, f, id+":control")
	raw, err := json.Marshal(metadataFixture(t, id))
	require.NoError(t, err)
	res := requestCreate(t, router, cfg, raw, "semantic-creator", "")
	require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
	require.JSONEq(t, string(raw), res.Body.String())
	stored := func(id string) map[string]any {
		data := readCreatedSubmodel(t, backend, id)
		delete(data, "id")
		return data
	}
	require.Equal(t, stored(id+":control"), stored(id))
	require.Equal(t, http.StatusConflict, requestCreate(t, router, cfg, raw, "semantic-creator", "").Code)
	const denied = "urn:test:create:rich-denied"
	raw, err = json.Marshal(metadataFixture(t, denied))
	require.NoError(t, err)
	raw = bytes.ReplaceAll(raw, []byte("urn:test:extra:2"), []byte("urn:test:unmatched"))
	before := createdTableCounts(t, f.db)
	require.Equal(t, http.StatusForbidden, requestCreate(t, router, cfg, raw, "semantic-creator", "").Code)
	require.Equal(t, before, createdTableCounts(t, f.db))
	require.Zero(t, countCreatedRows(t, f.db, denied))
}
