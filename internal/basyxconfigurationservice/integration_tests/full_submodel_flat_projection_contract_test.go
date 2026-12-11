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
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const flatProjectionCount = 36

func TestFlatSubmodelPageProjectionThroughOrdinaryServices(t *testing.T) {
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		storeFlatProjectionSubmodels(t, f)
	}
	issuer, issue := recorderTestIdentity(t)
	rules := []map[string]any{
		elementReadTestRule("flatProjectionRead", "/submodels"),
		elementReadTestRule("flatProjectionMasked", "/submodels", "$sme#value"),
	}
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, submodelProjectionPolicy(t, rules))
	for _, component := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(component, func(t *testing.T) {
			binary := processBinary(t, component)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			for _, limit := range []int{32, 33} {
				verifyFlatProjectionWindow(t, pair, "flatProjectionRead", false, limit)
				verifyFlatProjectionWindow(t, pair, "flatProjectionMasked", true, limit)
			}
		})
	}
}

func flatProjectionID(index int) string {
	return fmt.Sprintf("urn:fixture:flat-page:%02d", index)
}

func storeFlatProjectionSubmodels(t *testing.T, f *scopeFixture) {
	t.Helper()
	for index := range flatProjectionCount {
		text := wholeNamedProperty("Text", fmt.Sprintf("value-%02d", index))
		text["description"] = []any{map[string]any{"language": "en", "text": "Stored text"}}
		text["semanticId"] = wholeNamedReference("urn:flat-projection:semantic")
		text["valueId"] = wholeNamedReference("urn:flat-projection:value")
		count := map[string]any{"modelType": "Property", "idShort": "Count", "valueType": "xs:int", "value": "12"}
		flag := map[string]any{"modelType": "Property", "idShort": "Flag", "valueType": "xs:boolean", "value": "true"}
		elements := []any{count, flag, text}
		size := 32
		if index == 0 {
			size += 8
		}
		for leaf := len(elements); leaf < size; leaf++ {
			name := fmt.Sprintf("Extra%02d", leaf)
			elements = append(elements, wholeNamedProperty(name, name))
		}
		if index == 17 {
			elements = append(elements, map[string]any{"modelType": "SubmodelElementCollection",
				"idShort": "Nested", "value": []any{wholeNamedProperty("Member", "child")}})
		}
		storeWholeNamedSubmodel(t, f, flatProjectionID(index), "FlatProjection", elements)
	}
}

func verifyFlatProjectionWindow(t *testing.T, pair rootProjectionPair, actor string, masked bool, firstPageSize int) {
	t.Helper()
	selection := fmt.Sprintf("/submodels?idShort=FlatProjection&limit=%d", firstPageSize)
	left, right := pair.get(t, actor, selection)
	require.Empty(t, left.Header.Get("ETag"))
	require.Empty(t, right.Header.Get("ETag"))
	var first fullPageResult
	require.NoError(t, json.Unmarshal(right.Body, &first))
	require.Len(t, first.Result, firstPageSize)
	for index, model := range first.Result {
		verifyFlatProjectionModel(t, model, index, masked)
	}
	next := common.EncodeString(flatProjectionID(firstPageSize))
	require.Equal(t, map[string]any{"cursor": next}, first.Metadata)

	_, response := pair.get(t, actor, selection+"&cursor="+next)
	var remainder fullPageResult
	require.NoError(t, json.Unmarshal(response.Body, &remainder))
	require.Len(t, remainder.Result, flatProjectionCount-firstPageSize)
	require.Empty(t, remainder.Metadata)
	for index, model := range remainder.Result {
		verifyFlatProjectionModel(t, model, firstPageSize+index, masked)
	}
}

func verifyFlatProjectionModel(t *testing.T, model map[string]any, index int, masked bool) {
	t.Helper()
	require.Equal(t, flatProjectionID(index), model["id"])
	text := fullQueryElement(t, model, "Text")
	require.Equal(t, []any{map[string]any{"language": "en", "text": "Stored text"}}, text["description"])
	require.Equal(t, wholeNamedReference("urn:flat-projection:semantic"), text["semanticId"])
	require.Equal(t, wholeNamedReference("urn:flat-projection:value"), text["valueId"])
	for _, test := range []struct{ name, kind, value string }{
		{"Count", "xs:int", "12"},
		{"Flag", "xs:boolean", "true"},
		{"Text", "xs:string", fmt.Sprintf("value-%02d", index)},
	} {
		property := fullQueryElement(t, model, test.name)
		require.Equal(t, test.kind, property["valueType"])
		if masked {
			require.NotContains(t, property, "value")
		} else {
			require.Equal(t, test.value, property["value"])
		}
	}
	if index == 17 && !masked {
		nested := fullQueryElement(t, model, "Nested")
		require.Equal(t, []any{wholeNamedProperty("Member", "child")}, nested["value"])
	}
}

func TestFlatSubmodelFullQueryKeepsCallerMaskForScopedGrant(t *testing.T) {
	const actor = "flatProjectionQuery"
	rules := []any{elementReadTestRule(actor, fullQueryPath, "$sme#value")}
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", rules)
	storeFlatProjectionSubmodels(t, f)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeSubmodel, flatProjectionID(0), issuer, actor)))
	other := f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, other, linkedResourceGrant(t, f, rebac.TypeSubmodel, flatProjectionID(1), issuer, actor)))

	for _, api := range []environmentReadClient{standalone, environment} {
		verifyFlatQueryGrantAndCallerMask(t, api, actor, 32)
		verifyFlatQueryGrantAndCallerMask(t, api, actor, 33)
	}
}

func verifyFlatQueryGrantAndCallerMask(t *testing.T, api environmentReadClient, actor string, limit int) {
	t.Helper()
	const body = `{"$condition":{"$boolean":true},"$filters":[{"$fragment":"$sme#semanticId","$condition":{"$boolean":false}}]}`
	result := readFullSubmodelQuery(t, api, actor, fmt.Sprintf("?limit=%d", limit), []byte(body))
	require.Len(t, result.Result, limit)
	require.Equal(t, common.EncodeString(flatProjectionID(limit)), result.Metadata["cursor"])
	for index, model := range result.Result {
		require.Equal(t, flatProjectionID(index), model["id"])
		element := fullQueryElement(t, model, "Text")
		require.NotContains(t, element, "semanticId")
		require.Equal(t, []any{map[string]any{"language": "en", "text": "Stored text"}}, element["description"])
		if index == 0 {
			require.Equal(t, "value-00", element["value"])
		} else {
			require.NotContains(t, element, "value")
		}
	}
}
