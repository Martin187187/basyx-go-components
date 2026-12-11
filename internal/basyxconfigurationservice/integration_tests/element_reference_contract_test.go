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
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func referenceTestRules() []map[string]any {
	base := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/"
	return []map[string]any{
		elementReadTestRule("reader", "/submodels/*"),
		elementReadTestRule("ref", base+"C.Group.B/$reference"),
		elementReadTestRule("name", "/submodels/*", "$sme#idShort"),
		elementReadTestRule("value", "/submodels/*", "$sme.C.Group#value"),
	}
}

func TestLegacyAddressedReferenceProjection(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "representation_metadata"))
	routes := chi.NewRouter()
	for _, suffix := range []string{"", "/$metadata", "/$value", "/$reference"} {
		routes.Get(auth.ElementReadPattern+suffix, func(http.ResponseWriter, *http.Request) {})
	}
	publisher, err := abacpolicy.NewRepository(f.db, "alpha", routes, "")
	require.NoError(t, err)
	rules := append(referenceTestRules(), elementReadTestRule("row", "/submodels/*", "$sme.C.Group"))
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "legacy-reference")
	require.NoError(t, err)
	legacy := guardedTestRouter(t, f, publisher, nil, false)
	cfg := &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}}
	ctx := common.ContextWithConfig(t.Context(), cfg)
	const keys = `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:test:protected:collection"},{"type":"SubmodelElementCollection","value":"C"},{"type":"SubmodelElementCollection","value":"Group"},{"type":"Property","value":"B"}]}`
	for _, actor := range []string{"reader", "ref", "name", "value"} {
		got := collectionResponse(ctx, t, legacy, actor, "C.Group.B/$reference")
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.JSONEq(t, keys, got.Body.String())
		require.NotEmpty(t, got.Header().Get("ETag"))
	}
	for _, tc := range []struct {
		actor, path string
		status      int
	}{
		{"ref", "C.Group.B", http.StatusForbidden}, {"ref", "C.Group.B/$value", http.StatusForbidden},
		{"reader", "C.Missing/$reference", http.StatusNotFound}, {"row", "C.Group.B/$reference", http.StatusNotFound},
		{"reader", "C.Group[]/$reference", http.StatusBadRequest}, {"stranger", "C.Group.B/$reference", http.StatusForbidden},
	} {
		got := collectionResponse(ctx, t, legacy, tc.actor, tc.path)
		require.Equal(t, tc.status, got.Code, got.Body.String())
		if tc.status == http.StatusNotFound {
			require.Contains(t, got.Body.String(), "SMREPO-GETSMEREF-NOTFOUND")
		}
	}
	missing := elementResponse(ctx, t, legacy, "reader", "urn:missing:submodel", "C/$reference")
	require.Equal(t, http.StatusNotFound, missing.Code, missing.Body.String())
	require.Contains(t, missing.Body.String(), "404 Not Found: urn:missing:submodel")
}

func TestProtectedAddressedReferenceMatchesLegacy(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"collection_data", "representation_metadata", "unsupported_collection_child"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	cfg, publisher, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": referenceTestRules()}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "addressed-reference")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, actor := range []string{"reader", "ref", "name", "value", "stranger"} {
		for _, path := range []string{"C/$reference", "C.Group/$reference", "C.Group.B/$reference", "C.Group.B", "C.Group.B/$value", "C.Missing/$reference", "C.Group[]/$reference"} {
			want := collectionResponse(ctx, t, legacy, actor, path)
			got := collectionResponse(ctx, t, guarded, actor, path)
			require.Equal(t, want.Code, got.Code, "%s %s: %s", actor, path, got.Body.String())
			require.Equal(t, want.Header().Get("Content-Type"), got.Header().Get("Content-Type"))
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
			requireHTTPBodyParity(t, want, got)
		}
	}
	missing := elementResponse(ctx, t, guarded, "reader", "urn:missing:submodel", "C/$reference")
	require.Equal(t, http.StatusNotFound, missing.Code)
	require.Contains(t, missing.Body.String(), "404 Not Found: urn:missing:submodel")
	unsupported := collectionResponse(ctx, t, guarded, "reader", "C.Group.Unsupported/$reference")
	require.Equal(t, http.StatusServiceUnavailable, unsupported.Code, unsupported.Body.String())
	require.Contains(t, unsupported.Body.String(), "SMREPO-PROTECTEDREAD-UNSUPPORTED")
	verifyReferenceProjection(ctx, t, f)
	checkUnmatchedReferences(ctx, t, f, collectionIdentifier)
	checkUnmatchedReferences(ctx, t, f, "urn:missing:submodel")
}

func verifyReferenceProjection(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	const path = "C.Group.B"
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET",
		"path":       "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/" + path + "/$reference",
		"identifier": collectionIdentifier, "elementPath": path, "claims": map[string]string{"sub": "ref"}, "subjectKeys": []string{}})
	source := goqu.Func("basyx_enforcement.read_element", collectionIdentifier, path, false).As("p")
	data := goqu.Func("jsonb_strip_nulls", goqu.Func("to_jsonb", goqu.I("p")))
	query, args, err := dialect.From(source).Select(data).Order(goqu.I("p.ordinal").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := tx.QueryContext(ctx, query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var got []map[string]int
	for rows.Next() {
		var raw []byte
		require.NoError(t, rows.Scan(&raw))
		var item map[string]int
		require.NoError(t, json.Unmarshal(raw, &item))
		got = append(got, item)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []map[string]int{{"ordinal": 1, "model_kind": 10, "submodel_revision": 0}, {"ordinal": 2, "model_kind": 10, "submodel_revision": 0}, {"ordinal": 3, "model_kind": 11, "submodel_revision": 0}}, got)
	for _, mismatch := range []struct {
		path string
		core bool
	}{{"C.Group.A", false}, {path, true}} {
		var count int
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_element", collectionIdentifier, mismatch.path, mismatch.core)).Select(goqu.COUNT("*")), &count)
		require.Zero(t, count)
	}
	var private bool
	recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.reference_kinds(bigint,bigint)", "EXECUTE")), &private)
	require.False(t, private)
}

func checkUnmatchedReferences(ctx context.Context, t *testing.T, f *scopeFixture, id string) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	const path = "C"
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET",
		"path":       "/submodels/" + common.EncodeString(id) + "/submodel-elements/" + path + "/$reference",
		"identifier": id, "elementPath": path, "claims": map[string]string{"sub": "unmatched"}, "subjectKeys": []string{}})
	var count int
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_element", id, path, false)).Select(goqu.COUNT("*")), &count)
	require.Zero(t, count)
}

func seedEntityReference(t *testing.T, f *scopeFixture) string {
	t.Helper()
	entityName, propertyName := "Asset", "Reading"
	entityType := types.EntityTypeCoManagedEntity
	entity := types.NewEntity()
	entity.SetIDShort(&entityName)
	entity.SetEntityType(&entityType)
	property := types.NewProperty(types.DataTypeDefXSDString)
	property.SetIDShort(&propertyName)
	entity.SetStatements([]types.ISubmodelElement{property})
	model := types.NewSubmodel("urn:test:reference:entity")
	model.SetSubmodelElements([]types.ISubmodelElement{entity})
	db, err := smpersistence.NewSubmodelDatabaseFromDB(f.db, nil, "off")
	require.NoError(t, err)
	require.NoError(t, db.CreateSubmodel(common.ContextWithConfig(t.Context(), &common.Config{}), model))
	return model.ID()
}

func TestProtectedReferencePreservesListIndex(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	entityID := seedEntityReference(t, f)
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"names": "$sme#idShort"}), "reference-list")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	const id = "urn:scope:property"
	for _, path := range []string{"Pressure", "List", "List[0]"} {
		want := elementResponse(ctx, t, legacy, "names", id, path+"/$reference")
		got := elementResponse(ctx, t, guarded, "names", id, path+"/$reference")
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.JSONEq(t, want.Body.String(), got.Body.String())
		require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
	}
	item := elementResponse(ctx, t, guarded, "names", id, "List[0]/$reference")
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:scope:property"},{"type":"SubmodelElementList","value":"List"},{"type":"Property","value":"0"}]}`, item.Body.String())
	require.Equal(t, http.StatusNotFound, elementResponse(ctx, t, guarded, "names", id, "List[1]/$reference").Code)
	entity := elementResponse(ctx, t, legacy, "names", entityID, "Asset.Reading/$reference")
	require.Equal(t, http.StatusOK, entity.Code, entity.Body.String())
	require.Contains(t, entity.Body.String(), "Entity")
	gated := elementResponse(ctx, t, guarded, "names", entityID, "Asset.Reading/$reference")
	require.Equal(t, http.StatusServiceUnavailable, gated.Code, gated.Body.String())
	require.NotContains(t, gated.Body.String(), "Entity")
}

func TestReferenceResourcePredicatesStayGated(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	conditional := elementReadTestRule("conditional", "/submodels/*")
	conditional["FORMULA"] = map[string]any{"$and": []any{conditional["FORMULA"], map[string]any{"$eq": []any{map[string]string{"$field": "$sm#idShort"}, map[string]string{"$strVal": "Collections"}}}}}
	identifierRule := elementReadTestRule("identifier", "/submodels/*")
	identifierRule["FORMULA"] = map[string]any{"$and": []any{identifierRule["FORMULA"], map[string]any{"$eq": []any{map[string]string{"$field": "$sm#id"}, map[string]string{"$strVal": collectionIdentifier}}}}}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []map[string]any{conditional, identifierRule, elementReadTestRule("reader", "/submodels/*")}}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "conditional-reference")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	want := elementResponse(ctx, t, legacy, "conditional", "urn:missing:submodel", "C/$reference")
	require.Equal(t, http.StatusNotFound, want.Code, want.Body.String())
	require.Contains(t, want.Body.String(), "404 Not Found: urn:missing:submodel")
	for _, id := range []string{"urn:missing:submodel", collectionIdentifier} {
		got := elementResponse(ctx, t, guarded, "conditional", id, "C/$reference")
		require.Equal(t, http.StatusServiceUnavailable, got.Code, got.Body.String())
		require.Contains(t, got.Body.String(), "SMREPO-PROTECTEDREAD-UNSUPPORTED")
	}
	require.Equal(t, http.StatusOK, collectionResponse(ctx, t, guarded, "reader", "C/$reference").Code)
	require.Equal(t, http.StatusOK, collectionResponse(ctx, t, guarded, "conditional", "C").Code)
	ident := collectionResponse(ctx, t, guarded, "identifier", "C/$reference")
	require.Equal(t, http.StatusOK, ident.Code, ident.Body.String())
}
