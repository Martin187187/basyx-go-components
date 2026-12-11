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
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const fullQueryPath = "/query/submodels"
const fullQueryPrefix = "urn:fixture:full-query:"

func TestProtectedFullSubmodelQueryThroughOrdinaryServices(t *testing.T) {
	reader := elementReadTestRule("queryReader", fullQueryPath)
	masked := elementReadTestRule("queryMasked", fullQueryPath, "$sme#value")
	masked["FORMULA"] = map[string]any{"$and": []any{masked["FORMULA"], queryFieldEquals("$sm#idShort", "MetadataFixture")}}
	onlyGet := elementReadTestRule("getOnly", "/submodels")
	unsupported := elementReadTestRule("queryUnsupportedPolicy", fullQueryPath)
	unsupported["FILTER"] = map[string]any{"FRAGMENT": "$sme", "MATCH": true,
		"CONDITION": queryFieldEquals("$sme#semanticId.keys[].value", "urn:test:part")}
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", []any{reader, masked, onlyGet, unsupported})
	storeSubmodelFullQueryFixtures(t, f)
	relation := linkedResourceGrant(t, f, rebac.TypeSubmodel, fullQueryPrefix+"B", issuer, "queryMasked")
	peer := f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, peer, relation))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkProtectedFullSubmodelQuery(t, api)
		checkProtectedFullQueryMasks(t, api)
	}
	require.True(t, insertGrant(t, home, relation))
	for _, api := range []environmentReadClient{standalone, environment} {
		page := readFullSubmodelQuery(t, api, "queryMasked", "", fullQueryPayload(t, "B"))
		require.Len(t, page.Result, 1)
		require.Equal(t, fullQueryPrefix+"B", page.Result[0]["id"])
		require.Equal(t, "AQID", fullQueryElement(t, page.Result[0], "Binary")["value"])
		callerMasked := readFullSubmodelQuery(t, api, "queryMasked", "", []byte(`{
		  "$condition":{"$eq":[{"$field":"$sm#id"},{"$strVal":"urn:fixture:full-query:B"}]},
		  "$filters":[{"$fragment":"$sme.Binary#value","$condition":{"$boolean":false}}]
		}`))
		require.Len(t, callerMasked.Result, 1)
		require.Equal(t, fullQueryPrefix+"B", callerMasked.Result[0]["id"])
		require.NotContains(t, fullQueryElement(t, callerMasked.Result[0], "Binary"), "value")
		require.Equal(t, "element-value", fullQueryElement(t, callerMasked.Result[0], "ConfidentialChild")["value"])
	}
}

func storeSubmodelFullQueryFixtures(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, suffix := range []string{"A", "B", "C"} {
		doc := metadataFixture(t, fullQueryPrefix+suffix)
		if suffix == "B" {
			doc["idShort"] = "Excluded"
		}
		blob := map[string]any{"modelType": "Blob", "idShort": "Binary", "contentType": "application/octet-stream", "value": "AQID"}
		elements := append(doc["submodelElements"].([]any), blob)
		if suffix == "C" {
			for i := 1; i <= 99; i++ {
				elements = append(elements, map[string]any{"modelType": "Property", "idShort": fmt.Sprintf("P%03d", i), "valueType": "xs:string", "value": "Visible"})
			}
		}
		doc["submodelElements"] = elements
		model, err := jsonization.SubmodelFromJsonable(doc)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
}

func fullQueryPayload(t *testing.T, suffixes ...string) []byte {
	t.Helper()
	terms := make([]any, 0, len(suffixes))
	for _, suffix := range suffixes {
		terms = append(terms, queryFieldEquals("$sm#id", fullQueryPrefix+suffix))
	}
	var condition any = map[string]any{"$or": terms}
	if len(terms) == 1 {
		condition = terms[0]
	}
	payload, err := json.Marshal(map[string]any{"$condition": condition})
	require.NoError(t, err)
	return payload
}

func readFullSubmodelQuery(t *testing.T, api environmentReadClient, actor, query string, body []byte) fullPageResult {
	t.Helper()
	response := api.request(t, actor, http.MethodPost, fullQueryPath+query, body, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	require.Empty(t, response.Header.Get("ETag"))
	var page fullPageResult
	require.NoError(t, json.Unmarshal(response.Body, &page))
	require.NotNil(t, page.Result)
	require.NotContains(t, page.Metadata, "resultType")
	return page
}

func fullQueryElement(t *testing.T, submodel map[string]any, name string) map[string]any {
	t.Helper()
	elements, ok := submodel["submodelElements"].([]any)
	require.True(t, ok)
	for _, raw := range elements {
		element, ok := raw.(map[string]any)
		require.True(t, ok)
		if element["idShort"] == name {
			return element
		}
	}
	t.Fatalf("Expected Submodel element %q", name)
	return nil
}

func checkProtectedFullSubmodelQuery(t *testing.T, api environmentReadClient) {
	t.Helper()
	body := fullQueryPayload(t, "C", "A", "A", "missing")
	first := readFullSubmodelQuery(t, api, "queryReader", "?limit=1&extent=withoutBlobValue", body)
	require.Len(t, first.Result, 1)
	require.Equal(t, fullQueryPrefix+"A", first.Result[0]["id"])
	require.Equal(t, "AQID", fullQueryElement(t, first.Result[0], "Binary")["value"])
	require.Equal(t, "element-value", fullQueryElement(t, first.Result[0], "ConfidentialChild")["value"])
	require.Equal(t, metadataFixture(t, "fixture")["semanticId"], first.Result[0]["semanticId"])
	require.Equal(t, common.EncodeString(fullQueryPrefix+"C"), first.Metadata["cursor"])
	for _, suffix := range []string{"B", "C"} {
		last := readFullSubmodelQuery(t, api, "queryReader", "?limit=1&cursor="+common.EncodeString(fullQueryPrefix+suffix), body)
		require.Len(t, last.Result, 1)
		require.Equal(t, fullQueryPrefix+"C", last.Result[0]["id"])
		require.Len(t, last.Result[0]["submodelElements"], 100)
		require.Empty(t, last.Metadata)
	}
	readViaGet := fetchCollectionPage(t, api, "getOnly", "/submodels?limit=1")
	require.Len(t, readViaGet.Result, 1)
	require.Equal(t, fullQueryPrefix+"A", readViaGet.Result[0]["id"])
	for _, actor := range []string{"getOnly", "noQueryGrant"} {
		empty := readFullSubmodelQuery(t, api, actor, "", body)
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
	unqualified := api.request(t, "queryUnsupportedPolicy", http.MethodPost, fullQueryPath, body, "")
	require.Equal(t, http.StatusServiceUnavailable, unqualified.Status, string(unqualified.Body))
	for _, body := range []string{
		`{"$condition":{"$or":[{"$eq":[{"$field":"$sm#id"},{"$strVal":"urn:fixture:full-query:A"}]},{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"MetadataFixture"}]}]}}`,
		`{"$condition":{"$and":[{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Excluded"}]},{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"MetadataFixture"}]}]}}`,
		`{"$condition":{"$eq":[{"$field":"$sm#id"},{"$strVal":"urn:fixture:full-query:A"}]},"$filters":[{"$fragment":"$sme#value","$condition":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"MetadataFixture"}]}}]}`,
	} {
		rejected := api.request(t, "queryReader", http.MethodPost, fullQueryPath, []byte(body), "")
		require.Equal(t, http.StatusServiceUnavailable, rejected.Status, string(rejected.Body))
	}
}

func checkProtectedFullQueryMasks(t *testing.T, api environmentReadClient) {
	t.Helper()
	require.Empty(t, readFullSubmodelQuery(t, api, "queryMasked", "", fullQueryPayload(t, "B")).Result)
	body := fullQueryPayload(t, "A", "B", "C")
	page := readFullSubmodelQuery(t, api, "queryMasked", "", body)
	require.Len(t, page.Result, 2)
	require.Equal(t, fullQueryPrefix+"A", page.Result[0]["id"])
	require.Equal(t, fullQueryPrefix+"C", page.Result[1]["id"])
	require.NotContains(t, fullQueryElement(t, page.Result[0], "Binary"), "value")
	require.NotContains(t, fullQueryElement(t, page.Result[0], "ConfidentialChild"), "value")
	for _, suffix := range []string{"B", "missing"} {
		empty := readFullSubmodelQuery(t, api, "queryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+suffix), body)
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
}
