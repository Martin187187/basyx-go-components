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
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const mixedLeafModel = "urn:fixture:submodel:mixed-leaf"

func TestOrdinaryMixedSubmodelLeafMasks(t *testing.T) {
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		seedMixedLeafSubmodel(t, f)
	}
	issuer, issue := recorderTestIdentity(t)
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, mixedLeafPolicy(t))
	for _, mount := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(mount, func(t *testing.T) {
			binary := processBinary(t, mount)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifyMixedLeafPoint(t, pair)
			verifyMixedLeafPages(t, pair)
			verifySupplementalCompletePath(t, pair.guarded)
		})
	}
}

func mixedLeafPolicy(t *testing.T) []byte {
	t.Helper()
	objects := []map[string]string{
		{"IDENTIFIABLE": `$sm("*")`},
		{"ROUTE": "/submodels"}, {"ROUTE": "/submodels/*"},
		{"ROUTE": "/submodels/*/submodel-elements"},
		{"ROUTE": "/submodels/*/submodel-elements/*"},
		{"ROUTE": "/query/submodels"},
	}
	rules := []map[string]any{
		elementReadTestRule("general", "/submodels", "$sm#idShort", "$sm#semanticId", "$sme#idShort", "$sme.outside#semanticId"),
		elementReadTestRule("indexed", "/submodels", "$sme.items[0]#idShort", "$sm#supplementalSemanticIds[]"),
		elementReadTestRule("union", "/submodels", "$sme.items[]#idShort"),
		elementReadTestRule("union", "/submodels", "$sme.items[0]#idShort"),
		elementReadTestRule("reader", "/submodels"),
	}
	for _, rule := range rules {
		rule["OBJECTS"] = objects
	}
	rules[0]["ACL"].(map[string]any)["RIGHTS"] = []string{"READ", "UPDATE"}
	point := "/submodels/" + common.EncodeString(mixedLeafModel)
	for _, actor := range []string{"splitSupplemental", "allowSupplemental"} {
		for _, mask := range []string{"$sm#supplementalSemanticIds", "$sm#supplementalSemanticIds[]"} {
			rule := elementReadTestRule(actor, point, mask)
			rule["OBJECTS"] = []map[string]string{{"ROUTE": point}, {"ROUTE": point + "/$metadata"}}
			rules = append(rules, rule)
		}
	}
	rule := elementReadTestRule("allowSupplemental", point)
	rule["OBJECTS"] = []map[string]string{{"ROUTE": point}, {"ROUTE": point + "/$metadata"}}
	rules = append(rules, rule)
	return submodelProjectionPolicy(t, rules)
}

func verifySupplementalCompletePath(t *testing.T, client environmentReadClient) {
	t.Helper()
	point := "/submodels/" + common.EncodeString(mixedLeafModel)
	for _, path := range []string{point, point + "/$metadata"} {
		for _, check := range []struct {
			actor   string
			visible bool
		}{{"splitSupplemental", false}, {"allowSupplemental", true}} {
			result := client.request(t, check.actor, http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, result.Status, string(result.Body))
			var body map[string]any
			require.NoError(t, json.Unmarshal(result.Body, &body))
			_, supplemental := body["supplementalSemanticIds"]
			require.Equal(t, check.visible, supplemental)
			require.Contains(t, body, "semanticId")
		}
	}
}

func seedMixedLeafSubmodel(t *testing.T, f *scopeFixture) {
	t.Helper()
	reference := map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": "urn:reference:mixed-leaf"}}}
	outside := map[string]any{"modelType": "Property", "valueType": "xs:string", "idShort": "outside", "value": "outside", "semanticId": reference}
	listMember := func(value string) map[string]any {
		return map[string]any{"modelType": "Property", "valueType": "xs:string", "value": value}
	}
	items := map[string]any{"modelType": "SubmodelElementList", "idShort": "items", "typeValueListElement": "Property",
		"valueTypeListElement": "xs:string", "value": []any{listMember("first"), listMember("second")}}
	fixture := wholeNamedSubmodel(mixedLeafModel, "MixedLeaf", []any{outside, items})
	fixture["semanticId"] = reference
	fixture["supplementalSemanticIds"] = []any{reference}
	storeWholeNamedModel(t, f, fixture)
	owner := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(mixedLeafModel))
	for path, label := range map[string]string{"items[0]": "legacyFirst", "items[1]": "legacySecond"} {
		q, args, err := dialect.Update("submodel_element").Set(goqu.Record{"id_short": label}).
			Where(goqu.C("submodel_id").Eq(owner), goqu.C("idshort_path").Eq(path)).Prepared(true).ToSQL()
		require.NoError(t, err)
		result, err := f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
		changed, err := result.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, changed)
	}
}

func verifyMixedLeafPoint(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	path := "/submodels/" + common.EncodeString(mixedLeafModel)
	for _, actor := range []string{"general", "indexed", "union", "reader"} {
		_, result := pair.get(t, actor, path)
		var model map[string]any
		require.NoError(t, json.Unmarshal(result.Body, &model))
		assertMixedLeafProjection(t, actor, model)
	}
	_, point := pair.get(t, "general", path+"/submodel-elements/outside")
	require.Contains(t, string(point.Body), "outside")
	require.NotContains(t, string(point.Body), "semanticId")
	_, metadata := pair.get(t, "indexed", path+"/$metadata")
	require.NotContains(t, string(metadata.Body), "supplementalSemanticIds")
}

func verifyMixedLeafPages(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	_, collection := pair.get(t, "indexed", "/submodels")
	var page fullPageResult
	require.NoError(t, json.Unmarshal(collection.Body, &page))
	require.Len(t, page.Result, 1)
	assertMixedLeafProjection(t, "indexed", page.Result[0])
	raw, err := json.Marshal(map[string]any{"$condition": queryFieldEquals("$sm#id", mixedLeafModel)})
	require.NoError(t, err)
	for _, actor := range []string{"general", "indexed", "union"} {
		left := pair.legacy.request(t, actor, http.MethodPost, "/query/submodels", raw, "")
		right := pair.guarded.request(t, actor, http.MethodPost, "/query/submodels", raw, "")
		require.Equal(t, http.StatusOK, left.Status, string(left.Body))
		require.Equal(t, left.Status, right.Status, string(right.Body))
		require.JSONEq(t, string(left.Body), string(right.Body))
		var projected fullPageResult
		require.NoError(t, json.Unmarshal(right.Body, &projected))
		require.Len(t, projected.Result, 1)
		assertMixedLeafProjection(t, actor, projected.Result[0])
	}
}

func assertMixedLeafProjection(t *testing.T, actor string, model map[string]any) {
	t.Helper()
	elements := model["submodelElements"].([]any)
	require.Len(t, elements, 2)
	byLabel := map[string]map[string]any{}
	for _, element := range elements {
		item := element.(map[string]any)
		byLabel[item["idShort"].(string)] = item
	}
	require.NotNil(t, byLabel["outside"])
	require.NotNil(t, byLabel["items"])
	members := byLabel["items"]["value"].([]any)
	require.Len(t, members, 2)
	first, second := members[0].(map[string]any), members[1].(map[string]any)
	if actor == "general" {
		require.NotContains(t, model, "idShort")
		require.NotContains(t, model, "semanticId")
		require.NotContains(t, byLabel["outside"], "semanticId")
		require.NotContains(t, second, "idShort")
	} else {
		require.Contains(t, model, "idShort")
		require.Contains(t, model, "semanticId")
		require.Contains(t, byLabel["outside"], "semanticId")
		require.Equal(t, "legacySecond", second["idShort"])
	}
	if actor == "reader" {
		require.Equal(t, "legacyFirst", first["idShort"])
	} else {
		require.NotContains(t, first, "idShort")
	}
	if actor == "indexed" {
		require.NotContains(t, model, "supplementalSemanticIds")
	} else {
		require.Contains(t, model, "supplementalSemanticIds")
	}
}
