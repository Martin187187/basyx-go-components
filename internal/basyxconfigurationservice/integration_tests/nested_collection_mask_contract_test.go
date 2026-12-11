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

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const nestedCollectionID = "urn:fixture:collection:line"

func seedNestedCollection(t *testing.T, f *scopeFixture) {
	t.Helper()
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"modelType":"Submodel","id":"urn:fixture:collection:line","idShort":"Fixture","submodelElements":[
	  {"modelType":"SubmodelElementCollection","idShort":"Group","value":[
	    {"modelType":"SubmodelElementCollection","idShort":"Inner","value":[
	      {"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"sample","semanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:sem:Reading"}]}}
	    ]},{"modelType":"Property","idShort":"Peer","valueType":"xs:string","value":"peer"}]},
	  {"modelType":"SubmodelElementCollection","idShort":"ListGroup","value":[
	    {"modelType":"SubmodelElementList","idShort":"Series","typeValueListElement":"Property","valueTypeListElement":"xs:string","value":[{"modelType":"Property","valueType":"xs:string","value":"first"}]}
	  ]}]}`), &raw))
	model, err := jsonization.SubmodelFromJsonable(raw)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func nestedCollectionPolicy(t *testing.T) []byte {
	t.Helper()
	const outer = "$sme.Group#value"
	const inner = "$sme.Group.Inner#value"
	var rules []map[string]any
	for _, item := range []struct {
		actor string
		masks []string
	}{
		{"open", []string{""}}, {"parent", []string{outer}}, {"inner", []string{inner}},
		{"pair", []string{outer, inner}}, {"reverse", []string{inner, outer}}, {"restored", []string{inner, outer, ""}},
		{"leaf", []string{"$sme.Group.Inner.Reading#value"}}, {"pairLeaf", []string{outer, "$sme.Group.Inner.Reading#value"}},
		{"list", []string{"$sme.ListGroup.Series#value"}}, {"pairList", []string{"$sme.ListGroup#value", "$sme.ListGroup.Series#value"}},
		{"semantic", []string{"$sme#semanticId"}}, {"pairSemantic", []string{outer, "$sme#semanticId"}},
	} {
		for _, mask := range item.masks {
			rule := elementReadTestRule(item.actor, "/submodels/*", mask)
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/submodels/*"}, {"ROUTE": "/submodels"}}
			rules = append(rules, rule)
		}
	}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return raw
}

func TestNestedCollectionReadRequiresOneCompletePath(t *testing.T) {
	f := newFixture(t)
	seedNestedCollection(t, f)
	cfg, pub, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	_, err := pub.ImportPolicyAndActivate(t.Context(), nestedCollectionPolicy(t), "nested-read")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	root := addressedPathsRoute(nestedCollectionID, "")
	group := root + "/submodel-elements/Group"
	for _, path := range []string{group, group + "/$value", group + "/$path", root, root + "/$value", root + "/$path", root + addressedPathPage, "/submodels", "/submodels/$value", "/submodels/$path"} {
		verifyNestedCollectionMasks(ctx, t, legacy, guarded, path)
	}
	for _, suffix := range []string{"Inner", "Inner/$value", "Inner/$path", "Inner.Reading", "Inner.Reading/$value", "Inner.Reading/$reference"} {
		path := group + "." + suffix
		full := resourceRepresentationRequest(ctx, guarded, "open", path, "")
		got := resourceRepresentationRequest(ctx, guarded, "pair", path, "")
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.Equal(t, full.Body.String(), got.Body.String(), path)
		require.Equal(t, full.Header().Get("ETag"), got.Header().Get("ETag"), path)
	}
	for _, path := range []string{group, group + "/$value", root, root + "/$value"} {
		single := resourceRepresentationRequest(ctx, guarded, "leaf", path, "")
		paired := resourceRepresentationRequest(ctx, guarded, "pairLeaf", path, "")
		require.Equal(t, http.StatusOK, paired.Code, paired.Body.String())
		require.Equal(t, single.Body.String(), paired.Body.String(), path)
		require.NotContains(t, paired.Body.String(), "sample")
	}
	semantic := resourceRepresentationRequest(ctx, guarded, "pairSemantic", group, "")
	require.NotContains(t, semantic.Body.String(), "urn:sem:Reading")
	semantic = resourceRepresentationRequest(ctx, guarded, "pairSemantic", group+".Inner.Reading", "")
	require.Contains(t, semantic.Body.String(), "urn:sem:Reading")
	list := resourceRepresentationRequest(ctx, guarded, "pairList", root+"/submodel-elements/ListGroup/$path", "")
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	require.JSONEq(t, `["ListGroup","ListGroup.Series"]`, list.Body.String())
	checkScopedPathVisibility(ctx, t, f, guarded, pathGrantCase{nestedCollectionID, "pair", "Group", "Group.Inner", "Group.Inner.Reading"})
	verifyNestedCollectionProjection(ctx, t, f)
}

func verifyNestedCollectionMasks(ctx context.Context, t *testing.T, legacy, guarded http.Handler, path string) {
	t.Helper()
	pinned := resourceRepresentationRequest(ctx, legacy, "pair", path, "")
	full := resourceRepresentationRequest(ctx, guarded, "open", path, "")
	want := resourceRepresentationRequest(ctx, guarded, "inner", path, "")
	require.Equal(t, http.StatusOK, pinned.Code, "%s: %s", path, pinned.Body.String())
	require.Equal(t, http.StatusOK, want.Code, "%s: %s", path, want.Body.String())
	require.Equal(t, full.Body.String(), pinned.Body.String(), path)
	require.NotEqual(t, full.Body.String(), want.Body.String(), path)
	for _, actor := range []string{"pair", "reverse", "restored"} {
		expected := want
		if actor == "restored" {
			expected = full
		}
		got := resourceRepresentationRequest(ctx, guarded, actor, path, "")
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.Equal(t, expected.Body.String(), got.Body.String(), actor+" "+path)
		require.Equal(t, expected.Header().Get("ETag"), got.Header().Get("ETag"))
	}
	if previous := pinned.Header().Get("ETag"); previous != "" {
		fresh := resourceRepresentationRequest(ctx, guarded, "pair", path, previous)
		require.Equal(t, http.StatusOK, fresh.Code, path)
		require.Equal(t, want.Body.String(), fresh.Body.String())
		cached := resourceRepresentationRequest(ctx, guarded, "pair", path, fresh.Header().Get("ETag"))
		require.Equal(t, http.StatusNotModified, cached.Code, path)
		require.Empty(t, cached.Body.Bytes())
		require.Equal(t, fresh.Header().Get("ETag"), cached.Header().Get("ETag"))
	}
}

func verifyNestedCollectionProjection(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": addressedPathsRoute(nestedCollectionID, "/submodel-elements/Group"), "identifier": nestedCollectionID, "elementPath": "Group", "claims": map[string]string{"sub": "pair"}, "subjectKeys": []string{}})
	rows := dialect.From(goqu.Func("basyx_enforcement.read_element", nestedCollectionID, "Group", false)).Select(goqu.COUNT("*"))
	var count int
	recorderSQL(t, tx, rows.Where(goqu.C("property_value").Eq("sample")), &count)
	require.Zero(t, count)
	recorderSQL(t, tx, rows.Where(goqu.C("property_value").Eq("peer")), &count)
	require.Equal(t, 1, count)
}
