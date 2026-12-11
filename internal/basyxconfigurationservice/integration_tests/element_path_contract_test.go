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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func legacyPathRoute(t *testing.T, f *scopeFixture) (context.Context, http.Handler) {
	t.Helper()
	routes := chi.NewRouter()
	for _, suffix := range []string{"", "/$path", "/$value", "/$reference"} {
		routes.Get(auth.ElementReadPattern+suffix, func(http.ResponseWriter, *http.Request) {})
	}
	doc, err := abacpolicy.NewRepository(f.db, "alpha", routes, "")
	require.NoError(t, err)
	root := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C"
	rules := []map[string]any{
		elementReadTestRule("reader", "/submodels/*"),
		elementReadTestRule("names", "/submodels/*", "$sme#idShort"),
		elementReadTestRule("value", "/submodels/*", "$sme.C.Group#value"),
		elementReadTestRule("branch", "/submodels/*", "$sme.C.Group"),
		elementReadTestRule("path", root+"/$path"),
	}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(t.Context(), raw, "legacy-path-contract")
	require.NoError(t, err)
	cfg := &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}}
	return common.ContextWithConfig(t.Context(), cfg), guardedTestRouter(t, f, doc, nil, false)
}

func TestLegacyAddressedPathRepresentations(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	ctx, legacy := legacyPathRoute(t, f)
	for _, actor := range []string{"reader", "names", "value", "path"} {
		list := collectionResponse(ctx, t, legacy, actor, "C/$path")
		require.Equal(t, http.StatusOK, list.Code, list.Body.String())
		require.JSONEq(t, `["C","C.Empty","C.End","C.First","C.Group","C.Group.A","C.Group.B"]`, list.Body.String())
		tag := list.Header().Get("ETag")
		require.NotEmpty(t, tag)
		same := collectionResponse(ctx, t, legacy, actor, "C/$path", http.Header{"If-None-Match": []string{tag}})
		require.Equal(t, http.StatusNotModified, same.Code)
	}
	names := collectionResponse(ctx, t, legacy, "names", "C.Group.B")
	var property map[string]any
	require.NoError(t, json.Unmarshal(names.Body.Bytes(), &property))
	require.Equal(t, "B", property["idShort"])
	masked := collectionResponse(ctx, t, legacy, "value", "C.Group")
	var collection map[string]any
	require.NoError(t, json.Unmarshal(masked.Body.Bytes(), &collection))
	require.NotContains(t, collection, "value")
	require.JSONEq(t, `{}`, collectionResponse(ctx, t, legacy, "value", "C.Group/$value").Body.String())
	require.JSONEq(t, `["C.Group","C.Group.A","C.Group.B"]`, collectionResponse(ctx, t, legacy, "value", "C.Group/$path").Body.String())
	require.JSONEq(t, `["C","C.Empty","C.End","C.First"]`, collectionResponse(ctx, t, legacy, "branch", "C/$path").Body.String())
	require.Equal(t, http.StatusNotFound, collectionResponse(ctx, t, legacy, "branch", "C.Group.B/$path").Code)
	require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, legacy, "path", "C").Code)
	require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, legacy, "none", "C/$path").Code)
}

func TestLegacyAddressedListPaths(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	ctx, legacy := legacyPathRoute(t, f)
	const id = "urn:scope:property"
	for _, actor := range []string{"reader", "names"} {
		for _, path := range []string{"List/$path", "List/$path?level=core"} {
			got := elementResponse(ctx, t, legacy, actor, id, path)
			require.Equal(t, http.StatusOK, got.Code, got.Body.String())
			require.JSONEq(t, `["List","List[0]"]`, got.Body.String())
		}
		require.JSONEq(t, `["List[0]"]`, elementResponse(ctx, t, legacy, actor, id, "List[0]/$path").Body.String())
		require.Equal(t, http.StatusNotFound, elementResponse(ctx, t, legacy, actor, id, "List[1]/$path").Code)
	}
	var member map[string]any
	require.NoError(t, json.Unmarshal(elementResponse(ctx, t, legacy, "names", id, "List[0]").Body.Bytes(), &member))
	require.NotContains(t, member, "idShort")
}

func TestProtectedAddressedPathsUseOnlyOrderedProjection(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	root := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C"
	rules := []map[string]any{
		elementReadTestRule("reader", "/submodels/*"), elementReadTestRule("semantic", "/submodels/*", "$sme#semanticId"),
		elementReadTestRule("value", "/submodels/*", "$sme.C.Group#value"), elementReadTestRule("names", "/submodels/*", "$sme#idShort"),
		elementReadTestRule("path", root+"/$path"),
	}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "guarded-path")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, actor := range []string{"reader", "semantic", "names", "path", "none"} {
		for _, path := range []string{"C/$path", "C/$path?level=core", "C.Group.B/$path", "C.Missing/$path", "C/$path?level=invalid"} {
			want := collectionResponse(ctx, t, legacy, actor, path)
			got := collectionResponse(ctx, t, guarded, actor, path)
			require.Equal(t, want.Code, got.Code, got.Body.String())
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
			require.Equal(t, want.Header().Get("Content-Type"), got.Header().Get("Content-Type"))
			requireHTTPBodyParity(t, want, got)
		}
	}
	for _, check := range []struct{ path, expected string }{
		{"C.Group/$path", `["C.Group"]`}, {"C.Group/$path?level=core", `["C.Group"]`},
		{"C/$path", `["C","C.Empty","C.End","C.First","C.Group"]`},
		{"C/$path?level=core", `["C","C.Empty","C.End","C.First","C.Group"]`},
		{"C.Group.B/$path", `["C.Group.B"]`}, {"C.Empty/$path", `["C.Empty"]`},
	} {
		got := collectionResponse(ctx, t, guarded, "value", check.path)
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.JSONEq(t, check.expected, got.Body.String())
	}
	child := collectionResponse(ctx, t, guarded, "value", "C.Group.B")
	require.Equal(t, http.StatusOK, child.Code, child.Body.String())
	require.Contains(t, child.Body.String(), "data-C.Group.B")
	checkScopedPathVisibility(ctx, t, f, guarded, pathGrantCase{collectionIdentifier, "value", "C", "C.Group", "C.Group.B"})
	want := elementResponse(ctx, t, legacy, "reader", "urn:missing:submodel", "C/$path")
	got := elementResponse(ctx, t, guarded, "reader", "urn:missing:submodel", "C/$path")
	require.Equal(t, http.StatusNotFound, got.Code, got.Body.String())
	requireHTTPBodyParity(t, want, got)
	require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, guarded, "path", "C").Code)
	require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, guarded, "path", "C/$reference").Code)
	checkPathSQLProjection(ctx, t, f, "/$path")
	checkPathSQLProjection(ctx, t, f, "/$reference")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "unsupported_collection_child"))
	require.Equal(t, http.StatusServiceUnavailable, collectionResponse(ctx, t, guarded, "reader", "C/$path").Code)
	require.Equal(t, http.StatusOK, collectionResponse(ctx, t, guarded, "reader", "C/$path?level=core").Code)
}

type pathGrantCase struct {
	submodel, actor, listed, granted, member string
}

func checkScopedPathVisibility(ctx context.Context, t *testing.T, f *scopeFixture, guarded http.Handler, c pathGrantCase) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, guarded, c.actor)
	var id string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(c.submodel)), &id))
	gr := rebac.Grant{ObjectKey: rebac.ElementKey(id, c.granted), ObjectType: rebac.TypeElement, ObjectUUID: id, ElementPath: c.granted,
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, c.actor), SubjectIssuer: issuer, SubjectName: c.actor, CreatedBy: "path-test"}
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), gr))
	half := elementResponse(ctx, t, signed, c.actor, c.submodel, c.listed+"/$path")
	require.NotContains(t, half.Body.String(), c.member)
	require.Equal(t, http.StatusOK, half.Code, half.Body.String())
	tag := half.Header().Get("ETag")
	require.NotEmpty(t, tag)
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), gr))
	withGrant := elementResponse(ctx, t, signed, c.actor, c.submodel, c.listed+"/$path", http.Header{"If-None-Match": []string{tag}})
	require.Equal(t, http.StatusOK, withGrant.Code, withGrant.Body.String())
	require.Contains(t, withGrant.Body.String(), c.member)
	grantedTag := withGrant.Header().Get("ETag")
	require.NotEqual(t, tag, grantedTag)
	tx, err := f.service(t, f.alpha, "alpha").BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, gr))
	require.NoError(t, tx.Commit())
	revoked := elementResponse(ctx, t, signed, c.actor, c.submodel, c.listed+"/$path", http.Header{"If-None-Match": []string{grantedTag}})
	require.Equal(t, http.StatusOK, revoked.Code, revoked.Body.String())
	require.NotContains(t, revoked.Body.String(), c.member)
	require.Equal(t, tag, revoked.Header().Get("ETag"))
}

func TestProtectedConditionalCollectionPathMasks(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, _, guarded := guardedReadFixture(t, f)
	rule := elementReadTestRule("dynamic", "/submodels/*")
	rule["FORMULA"] = map[string]bool{"$boolean": true}
	rule["FILTER"] = map[string]any{"FRAGMENT": "$sme.C.Group#value", "CONDITION": map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "sub"}}, map[string]string{"$strVal": "visible"}}}}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []map[string]any{rule, elementReadTestRule("overlap", "/submodels/*", "$sme#semanticId")}}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "conditional-paths")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, actor := range []string{"visible", "overlap", "hidden"} {
		result := collectionResponse(ctx, t, guarded, actor, "C.Group/$path")
		require.Equal(t, http.StatusOK, result.Code, result.Body.String())
		if actor == "hidden" {
			require.JSONEq(t, `["C.Group"]`, result.Body.String())
		} else {
			require.JSONEq(t, `["C.Group","C.Group.A","C.Group.B"]`, result.Body.String())
		}
	}
}

func checkPathSQLProjection(ctx context.Context, t *testing.T, f *scopeFixture, suffix string) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	const path = "C.Group"
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/" + path + suffix,
		"identifier": collectionIdentifier, "elementPath": path, "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}, "coreOnly": true})
	payload := goqu.Func("basyx_enforcement.read_element", collectionIdentifier, path, true)
	paths := goqu.Func("basyx_enforcement.read_element_paths", collectionIdentifier, path, true)
	var count int
	if suffix == "/$reference" {
		recorderSQL(t, tx, dialect.From(paths).Select(goqu.COUNT("*")), &count)
		require.Zero(t, count)
		return
	}
	recorderSQL(t, tx, dialect.From(payload).Select(goqu.COUNT("*")), &count)
	require.Zero(t, count)
	for _, mismatch := range []struct {
		path string
		core bool
	}{{"C.End", true}, {path, false}} {
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_element_paths", collectionIdentifier, mismatch.path, mismatch.core)).Select(goqu.COUNT("*")), &count)
		require.Zero(t, count)
	}
	query, args, err := dialect.From(paths.As("p")).Select(goqu.Func("to_jsonb", goqu.I("p"))).Order(goqu.I("p.element_path").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := tx.QueryContext(ctx, query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var observed []map[string]any
	for rows.Next() {
		var raw []byte
		require.NoError(t, rows.Scan(&raw))
		var item map[string]any
		require.NoError(t, json.Unmarshal(raw, &item))
		observed = append(observed, item)
	}
	require.NoError(t, rows.Err())
	var expected []map[string]any
	for _, path := range []string{"C.Group", "C.Group.A", "C.Group.B"} {
		expected = append(expected, map[string]any{"element_path": path, "submodel_revision": float64(0)})
	}
	require.Equal(t, expected, observed)
}

func TestProtectedListPathsRespectValueVisibility(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	cfg, publisher, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"reader": "", "names": "$sme#idShort", "private": "$sme.List#value"}), "list-path")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	const id = "urn:scope:property"
	for _, actor := range []string{"reader", "names"} {
		for _, path := range []string{"List/$path", "List/$path?level=core", "List[0]/$path", "List[1]/$path"} {
			want := elementResponse(ctx, t, legacy, actor, id, path)
			got := elementResponse(ctx, t, guarded, actor, id, path)
			require.Equal(t, want.Code, got.Code, got.Body.String())
			requireHTTPBodyParity(t, want, got)
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		}
	}
	for _, path := range []string{"List/$path", "List/$path?level=core", "List[0]/$path"} {
		want := elementResponse(ctx, t, legacy, "private", id, path)
		got := elementResponse(ctx, t, guarded, "private", id, path)
		require.Equal(t, http.StatusOK, want.Code, want.Body.String())
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		requireHTTPBodyParity(t, want, got)
		require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		expected := `["List"]`
		if path == "List[0]/$path" {
			expected = `["List[0]"]`
		}
		require.JSONEq(t, expected, got.Body.String())
	}
	checkScopedPathVisibility(ctx, t, f, guarded, pathGrantCase{id, "private", "List", "List", "List[0]"})
}

func TestProtectedAncestorListingPrunesHiddenListPositions(t *testing.T) {
	f := newFixture(t)
	for _, fixture := range []string{"collection_data", "nested_path_list"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, fixture))
	}
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"private": "$sme.C.Group.Steps#value"}), "nested-list")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, path := range []string{"C/$path", "C.Group/$path", "C.Group.Steps/$path", "C.Group.Steps/$path?level=core"} {
		want := collectionResponse(ctx, t, legacy, "private", path)
		got := collectionResponse(ctx, t, guarded, "private", path)
		require.Equal(t, http.StatusOK, want.Code, want.Body.String())
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		requireHTTPBodyParity(t, want, got)
		require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		var paths []string
		require.NoError(t, json.Unmarshal(got.Body.Bytes(), &paths))
		require.Contains(t, paths, "C.Group.Steps")
		require.NotContains(t, paths, "C.Group.Steps[0]")
		require.NotContains(t, paths, "C.Group.Steps[1]")
	}
	want := collectionResponse(ctx, t, legacy, "private", "C.Group.Steps[1]/$path")
	got := collectionResponse(ctx, t, guarded, "private", "C.Group.Steps[1]/$path")
	require.Equal(t, http.StatusOK, want.Code, want.Body.String())
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	requireHTTPBodyParity(t, want, got)
	require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
	require.JSONEq(t, `["C.Group.Steps[1]"]`, got.Body.String())
}
