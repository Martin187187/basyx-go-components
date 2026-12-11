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
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const (
	wholeNamedFirst        = "urn:fixture:whole-named:A"
	wholeNamedSecond       = "urn:fixture:whole-named:B"
	wholeNamedCollection   = "$sme.NewTestCollection"
	wholeNamedList         = "$sme.NewTestList"
	wholeNamedManufacturer = "$sme.ManufacturerName"
	wholeNamedDirect       = "/submodel-elements/NewTestCollection.ManufacturerName"
	stockSemanticBase      = "http://acplt.org/SubmodelTemplates/AssetIdentification"
)

func TestSubmodelWholeNamedElementProjectionThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		seedWholeNamedSubmodels(t, f)
	}
	issuer, issue := stockWholeNamedClaims(t)
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, stockWholeNamedOrdinaryPolicy(t))
	for _, part := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			binary := processBinary(t, part)
			client := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifyWholeNamedTree(t, client)
			verifyStockWholeNamedRoles(t, client)
			verifyWholeNamedPageShapes(t, client)
			verifyWholeNamedDirect(t, client)
			verifyMixedWholeNamedMasks(t, client)
			verifyWholeNamedQuery(t, client)
		})
	}
	verifyUnqualifiedWholeNamedMasks(t, guarded)
}

func stockWholeNamedClaims(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(subject, audience string, expiry time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": expiry.Unix()}
		switch subject {
		case "stockEditor":
			claims["role"] = "editor"
		case "stockViewer":
			claims["role"] = "viewer"
		case "stockMember":
			claims["role"], claims["clear"] = "editor", 2
		}
		return sign(claims)
	}
}

func stockWholeNamedOrdinaryPolicy(t *testing.T) []byte {
	t.Helper()
	const path = "../../../internal/submodelrepository/query_integration_tests/security_env/access-rules.json"
	file, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(file, &doc))
	access := doc["AllAccessPermissionRules"]
	var rules []map[string]any
	require.NoError(t, json.Unmarshal(access["rules"], &rules))
	for _, rule := range rules {
		if _, namedObjects := rule["USEOBJECTS"]; namedObjects {
			delete(rule, "USEOBJECTS")
			rule["OBJECTS"] = []map[string]string{{"ROUTE": "/submodels"}}
		}
	}
	ordinaryRules, err := json.Marshal(append(rules, wholeNamedElementRules()...))
	require.NoError(t, err)
	access["rules"] = ordinaryRules
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

func wholeNamedElementRules() []map[string]any {
	const route = "/submodels"
	return []map[string]any{
		elementReadTestRule("manufacturer", route, wholeNamedManufacturer),
		elementReadTestRule("queryWhole", fullQueryPath, wholeNamedManufacturer),
		elementReadTestRule("collection", route, wholeNamedCollection),
		elementReadTestRule("collection", route+"/"+common.EncodeString(wholeNamedFirst)+wholeNamedDirect),
		elementReadTestRule("list", route, wholeNamedList),
		elementReadTestRule("overlap", route, wholeNamedList),
		elementReadTestRule("overlap", route, wholeNamedCollection),
		wholeNamedOwnerRule(wholeNamedFirst, wholeNamedManufacturer),
		wholeNamedOwnerRule(wholeNamedSecond),
		elementReadTestRule("mixedProjection", route, wholeNamedCollection),
		elementReadTestRule("mixedProjection", route, "$sme.NewTestCollection.ManufacturerName#value"),
		elementReadTestRule("mixedGlobalValue", route, wholeNamedCollection),
		elementReadTestRule("mixedGlobalValue", route, "$sme#value"),
		elementReadTestRule("mixedListValue", route, wholeNamedList),
		elementReadTestRule("mixedListValue", route, "$sme.NewTestList#value"),
		elementReadTestRule("mixedSameRule", route, wholeNamedCollection, "$sme.NewTestList#value"),
		elementReadTestRule("separateCompleteGrant", route, wholeNamedCollection),
		elementReadTestRule("separateCompleteGrant", route, "$sme.NewTestCollection.ManufacturerName#value"),
		elementReadTestRule("separateCompleteGrant", route, wholeNamedList),
	}
}

func wholeNamedOwnerRule(owner string, masks ...string) map[string]any {
	rule := elementReadTestRule("ownerSelection", "/submodels", masks...)
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#id", owner)}}
	return rule
}

func seedWholeNamedSubmodels(t *testing.T, f *scopeFixture) {
	t.Helper()
	for n, id := range []string{wholeNamedFirst, wholeNamedSecond} {
		model := wholeNamedSubmodel(id, "WholeNamed", []any{
			wholeNamedProperty("InstanceId", id), wholeNamedProperty("ManufacturerName", "outer"),
			wholeNamedProperty("ManufacturerNameOther", "independent"),
			map[string]any{"modelType": "SubmodelElementCollection", "idShort": "NewTestCollection", "value": []any{wholeNamedProperty("ManufacturerName", "inner")}},
			map[string]any{"modelType": "SubmodelElementList", "idShort": "NewTestList", "typeValueListElement": "Property",
				"valueTypeListElement": "xs:string", "value": []any{wholeNamedProperty("", "member")}},
		})
		model["semanticId"] = wholeNamedReference([]string{stockSemanticBase + "_4", stockSemanticBase}[n])
		model["supplementalSemanticIds"] = []any{wholeNamedReference("urn:fixture:whole-named:supplemental")}
		storeWholeNamedModel(t, f, model)
	}
	flat := []any{wholeNamedProperty("InstanceId", "flat"), wholeNamedProperty("ManufacturerName", "excluded")}
	for n := range 32 {
		storeWholeNamedSubmodel(t, f, fmt.Sprintf("urn:fixture:whole-named:flat:%02d", n), "FlatNamed", flat)
	}
	wide := []any{wholeNamedProperty("ManufacturerName", "excluded")}
	for n := range 100 {
		wide = append(wide, wholeNamedProperty(fmt.Sprintf("Root%03d", n), "visible"))
	}
	storeWholeNamedSubmodel(t, f, "urn:fixture:whole-named:wide", "WideNamed", wide)
}

func wholeNamedProperty(name, value string) map[string]any {
	element := map[string]any{"modelType": "Property", "valueType": "xs:string", "value": value}
	if name != "" {
		element["idShort"] = name
	}
	return element
}

func wholeNamedReference(key string) map[string]any {
	return map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": key}}}
}

func wholeNamedSubmodel(id, shortName string, elements []any) map[string]any {
	return map[string]any{"modelType": "Submodel", "id": id, "idShort": shortName, "submodelElements": elements}
}

func storeWholeNamedSubmodel(t *testing.T, f *scopeFixture, id, shortName string, elements []any) {
	t.Helper()
	storeWholeNamedModel(t, f, wholeNamedSubmodel(id, shortName, elements))
}

func storeWholeNamedModel(t *testing.T, f *scopeFixture, payload map[string]any) {
	t.Helper()
	model, err := jsonization.SubmodelFromJsonable(payload)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func readWholeNamedPage(t *testing.T, client rootProjectionPair, actor, selector string) []map[string]any {
	t.Helper()
	_, response := client.get(t, actor, "/submodels?idShort="+selector)
	var page fullPageResult
	require.NoError(t, json.Unmarshal(response.Body, &page))
	require.Empty(t, page.Metadata)
	return page.Result
}

func verifyWholeNamedTree(t *testing.T, client rootProjectionPair) {
	t.Helper()
	for _, scenario := range []struct{ actor, excluded string }{
		{"manufacturer", "ManufacturerName"}, {"collection", "NewTestCollection"}, {"list", "NewTestList"}, {"overlap", ""},
	} {
		t.Run(scenario.actor, func(t *testing.T) {
			models := readWholeNamedPage(t, client, scenario.actor, "WholeNamed")
			require.Len(t, models, 2)
			for _, model := range models {
				roots := wholeNamedRootElements(t, model)
				assertWholeNamedTree(t, roots, scenario.excluded)
			}
		})
	}
	models := readWholeNamedPage(t, client, "ownerSelection", "WholeNamed")
	require.Len(t, models, 2)
	require.Equal(t, wholeNamedFirst, models[0]["id"])
	require.Equal(t, wholeNamedSecond, models[1]["id"])
	assertWholeNamedTree(t, wholeNamedRootElements(t, models[0]), "ManufacturerName")
	assertWholeNamedTree(t, wholeNamedRootElements(t, models[1]), "")
}

func verifyStockWholeNamedRoles(t *testing.T, client rootProjectionPair) {
	t.Helper()
	for _, scenario := range []struct {
		actor, excluded string
		semanticOwner   int
		supplemental    bool
	}{
		{"stockEditor", "NewTestCollection", 0, false},
		{"stockViewer", "NewTestList", 1, true},
		{"stockMember", "", 0, true},
	} {
		models := readWholeNamedPage(t, client, scenario.actor, "WholeNamed")
		require.Len(t, models, 2)
		for owner, model := range models {
			assertWholeNamedTree(t, wholeNamedRootElements(t, model), scenario.excluded)
			_, semanticVisible := model["semanticId"]
			_, supplementalVisible := model["supplementalSemanticIds"]
			require.Equal(t, scenario.semanticOwner == owner, semanticVisible, scenario.actor)
			require.Equal(t, scenario.supplemental, supplementalVisible, scenario.actor)
		}
	}
}

func wholeNamedRootElements(t *testing.T, model map[string]any) map[string]map[string]any {
	t.Helper()
	items, ok := model["submodelElements"].([]any)
	require.True(t, ok, "%v", model)
	roots := make(map[string]map[string]any, len(items))
	for _, item := range items {
		element := item.(map[string]any)
		roots[element["idShort"].(string)] = element
	}
	require.Len(t, roots, len(items))
	return roots
}

func assertWholeNamedTree(t *testing.T, roots map[string]map[string]any, excluded string) {
	t.Helper()
	for _, name := range []string{"InstanceId", "ManufacturerName", "ManufacturerNameOther", "NewTestCollection", "NewTestList"} {
		if excluded == name {
			require.NotContains(t, roots, name)
			continue
		}
		require.Contains(t, roots, name)
	}
	if collection := roots["NewTestCollection"]; collection != nil {
		require.Equal(t, []any{wholeNamedProperty("ManufacturerName", "inner")}, collection["value"])
	}
	if list := roots["NewTestList"]; list != nil {
		require.Equal(t, []any{wholeNamedProperty("", "member")}, list["value"])
	}
}

func verifyWholeNamedPageShapes(t *testing.T, client rootProjectionPair) {
	t.Helper()
	flat := readWholeNamedPage(t, client, "manufacturer", "FlatNamed&limit=33")
	require.Len(t, flat, 32)
	for _, model := range flat {
		roots := wholeNamedRootElements(t, model)
		require.Equal(t, map[string]map[string]any{"InstanceId": wholeNamedProperty("InstanceId", "flat")}, roots)
	}
	wide := readWholeNamedPage(t, client, "manufacturer", "WideNamed")
	require.Len(t, wide, 1)
	roots := wholeNamedRootElements(t, wide[0])
	require.Len(t, roots, 100)
	require.Contains(t, roots, "Root099")
	require.NotContains(t, roots, "ManufacturerName")
}

func verifyWholeNamedDirect(t *testing.T, client rootProjectionPair) {
	t.Helper()
	path := "/submodels/" + common.EncodeString(wholeNamedFirst) + wholeNamedDirect
	legacy, protected := client.get(t, "collection", path)
	var body map[string]any
	require.NoError(t, json.Unmarshal(protected.Body, &body))
	require.Equal(t, wholeNamedProperty("ManufacturerName", "inner"), body)
	require.NotEmpty(t, legacy.Header.Get("ETag"))
	require.NotEmpty(t, protected.Header.Get("ETag"))
	for _, arm := range []environmentReadClient{client.legacy, client.guarded} {
		denied := arm.request(t, "manufacturer", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
	}
}

func verifyMixedWholeNamedMasks(t *testing.T, client rootProjectionPair) {
	t.Helper()
	models := readGuardedMixedPage(t, client.guarded, "mixedProjection")
	for _, model := range models {
		roots := wholeNamedRootElements(t, model)
		collection := roots["NewTestCollection"]
		require.NotEmpty(t, collection)
		leaf := wholeNamedProperty("ManufacturerName", "")
		delete(leaf, "value")
		require.Equal(t, []any{leaf}, collection["value"])
	}
	verifyWholeNamedContainerValueMasks(t, client)
	models = readWholeNamedPage(t, client, "separateCompleteGrant", "WholeNamed")
	require.Len(t, models, 2)
	for _, model := range models {
		assertWholeNamedTree(t, wholeNamedRootElements(t, model), "")
	}
}

func readGuardedMixedPage(t *testing.T, client environmentReadClient, actor string) []map[string]any {
	t.Helper()
	response := client.request(t, actor, http.MethodGet, "/submodels?idShort=WholeNamed", nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	var page fullPageResult
	require.NoError(t, json.Unmarshal(response.Body, &page))
	require.Len(t, page.Result, 2)
	return page.Result
}

func verifyWholeNamedContainerValueMasks(t *testing.T, client rootProjectionPair) {
	t.Helper()
	for _, scenario := range []struct{ actor, root, visibleRoot string }{
		{"mixedGlobalValue", "NewTestCollection", "NewTestList"},
		{"mixedListValue", "NewTestList", "NewTestCollection"},
	} {
		for _, model := range readGuardedMixedPage(t, client.guarded, scenario.actor) {
			roots := wholeNamedRootElements(t, model)
			require.Contains(t, roots, scenario.root)
			require.NotContains(t, roots[scenario.root], "value")
			require.Contains(t, roots[scenario.visibleRoot], "value")
		}
	}
	for _, model := range readWholeNamedPage(t, client, "mixedSameRule", "WholeNamed") {
		roots := wholeNamedRootElements(t, model)
		require.NotContains(t, roots, "NewTestCollection")
		require.Contains(t, roots, "NewTestList")
		require.NotContains(t, roots["NewTestList"], "value")
	}
}

func verifyWholeNamedQuery(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	body := []byte(`{"$condition":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"WholeNamed"}]}}`)
	legacy := readFullSubmodelQuery(t, pair.legacy, "queryWhole", "", body)
	guarded := readFullSubmodelQuery(t, pair.guarded, "queryWhole", "", body)
	require.Equal(t, legacy, guarded)
	require.Len(t, guarded.Result, 2)
	for _, model := range guarded.Result {
		roots := wholeNamedRootElements(t, model)
		assertWholeNamedTree(t, roots, "ManufacturerName")
	}
}

func verifyUnqualifiedWholeNamedMasks(t *testing.T, f *scopeFixture) {
	t.Helper()
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	conditions := map[string]any{"MATCH": true, "CONDITION": queryFieldEquals("$sme#idShort", "ManufacturerName")}
	cases := map[string]map[string]any{
		"unrelated route":         elementReadTestRule("unqualified", "/concept-descriptions/*", wholeNamedManufacturer),
		"indexed list":            elementReadTestRule("unqualified", "/submodels", wholeNamedList+"[]"),
		"unqualified mixed field": elementReadTestRule("unqualified", "/submodels", wholeNamedManufacturer, "$sme#semanticId"),
	}
	for key, value := range conditions {
		rule := elementReadTestRule("unqualified", "/submodels", wholeNamedManufacturer)
		rule["FILTER"].(map[string]any)[key] = value
		cases[key] = rule
	}
	for name, rule := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := publisher.ImportPolicyAndActivate(t.Context(), submodelProjectionPolicy(t, []map[string]any{rule}), "unsupported-whole-element")
			require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")
		})
	}
}
