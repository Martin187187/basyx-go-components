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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const linkedValueID = "urn:fixture:linked-value-model"
const linkedTreeDepthID = "urn:fixture:linked-tree-depth"

func linkedValuePath(shell, target string) string {
	return "/shells/" + common.EncodeString(shell) + "/submodels/" + common.EncodeString(target) + "/$value"
}

func seedLinkedValue(t *testing.T, f *scopeFixture) {
	t.Helper()
	raw := map[string]any{"modelType": "Submodel", "id": linkedValueID, "idShort": "LinkedValueFixture",
		"description": []any{map[string]any{"language": "en", "text": "Linked example"}}, "submodelElements": []any{
			map[string]any{"modelType": "Blob", "idShort": "LinkedBytes", "contentType": "text/plain", "value": "c2FtcGxl"},
			map[string]any{"modelType": "SubmodelElementCollection", "idShort": "LinkedMeasurements", "value": []any{
				map[string]any{"modelType": "Property", "idShort": "Count", "valueType": "xs:int", "value": "7"},
			}},
			map[string]any{"modelType": "SubmodelElementList", "idShort": "LinkedReadings", "typeValueListElement": "Property", "valueTypeListElement": "xs:string", "value": []any{
				map[string]any{"modelType": "Property", "valueType": "xs:string", "value": "one"}, map[string]any{"modelType": "Property", "valueType": "xs:string", "value": "two"},
			}},
		}}
	model, err := jsonization.SubmodelFromJsonable(raw)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func seedLinkedTreeDepth(t *testing.T, f *scopeFixture) {
	t.Helper()
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"modelType":"Submodel","id":"`+linkedTreeDepthID+`","submodelElements":[
		{"modelType":"SubmodelElementCollection","idShort":"DepthRoot","value":[
			{"modelType":"Property","idShort":"Immediate","valueType":"xs:string","value":"visible"},
			{"modelType":"SubmodelElementCollection","idShort":"Nested","value":[
				{"modelType":"Property","idShort":"Grandchild","valueType":"xs:string","value":"visible"}
			]}
		]}
	]}`), &raw))
	model, err := jsonization.SubmodelFromJsonable(raw)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func linkedValueRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	path := linkedValuePath(linkedShellID, linkedValueID)
	denied := elementReadTestRule("linkedValueRow", path)
	denied["FORMULA"] = map[string]any{"$and": []any{denied["FORMULA"], queryFieldEquals("$sm#idShort", "absent")}}
	return []map[string]any{elementReadTestRule("linkedValueMask", parent), elementReadTestRule("linkedValueMask", path, "$sme.LinkedMeasurements#value", "$sme.LinkedReadings#value", "$sme.LinkedBytes#value"),
		elementReadTestRule("linkedValueRow", parent), denied, elementReadTestRule("linkedMaskedParent", path), elementReadTestRule("linkedParentFormula", path),
		elementReadTestRule("linkedValueTargetOnly", path)}
}

func verifyLinkedValueOK(t *testing.T, api environmentReadClient, actor, path string, want map[string]any) {
	t.Helper()
	resp := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, resp.Status, string(resp.Body))
	expected, err := json.Marshal(want)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(resp.Body))
	etag := resp.Header.Get("ETag")
	require.NotEmpty(t, etag)
	for _, match := range []string{"*", etag} {
		got := api.request(t, actor, http.MethodGet, path, nil, match)
		require.Equal(t, http.StatusNotModified, got.Status, string(got.Body))
		require.Empty(t, got.Body)
		require.Equal(t, etag, got.Header.Get("ETag"))
	}
}

func verifyLinkedValueReads(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	path := linkedValuePath(linkedShellID, linkedValueID)
	blob := map[string]any{"contentType": "text/plain"}
	group := map[string]any{"Count": 7}
	readings := []any{"one", "two"}
	deep := map[string]any{"LinkedBytes": blob, "LinkedMeasurements": group, "LinkedReadings": readings}
	for _, api := range clients {
		verifyLinkedValueOK(t, api, "linkedAll", path, deep)
		verifyLinkedValueOK(t, api, "linkedMaskedParent", path, deep)
		verifyLinkedValueOK(t, api, "linkedAll", path+"?level=core", map[string]any{"LinkedBytes": blob, "LinkedMeasurements": map[string]any{}, "LinkedReadings": []any{}})
		verifyLinkedValueOK(t, api, "linkedAll", path+"?extent=withBlobValue", map[string]any{"LinkedBytes": map[string]any{"contentType": "text/plain", "value": "c2FtcGxl"}, "LinkedMeasurements": group, "LinkedReadings": readings})
		verifyLinkedValueOK(t, api, "linkedValueMask", path+"?extent=withBlobValue", map[string]any{"LinkedBytes": blob})
		verifyLinkedValueOK(t, api, "linkedAll", linkedValuePath(linkedShellID, linkedEmptyPathID), map[string]any{})
		for _, c := range []struct {
			actor, path, detail string
			status              int
		}{
			{"linkedNeither", path, "", 403}, {"linkedValueTargetOnly", path, "", 403}, {"linkedParentFormula", path, "AASREPO-GETAASBYID-AASNOTFOUND", 404},
			{"linkedValueRow", path, "GetSubmodelByIDValueOnly", 404}, {"linkedAll", linkedValuePath(linkedShellID, linkedMissingID), "GetSubmodelByIDValueOnly", 404},
			{"linkedAll", linkedValuePath(linkedShellID, linkedOtherID) + "?extent=invalid", "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND", 404},
			{"linkedAll", path + "?level=bad&extent=bad", "InvalidLevelParameter", 400}, {"linkedAll", path + "?extent=bad", "InvalidExtentParameter", 400},
		} {
			checkLinkedReferenceStage(t, api, c.actor, c.path, c.status, c.detail)
		}
	}
}

func verifyLinkedValueBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	role := f.service(t, f.protected, "alpha")
	for _, test := range []struct {
		path, extent, function string
		accepted               bool
	}{
		{linkedValuePath(linkedShellID, linkedValueID), "withBlobValue", "read_submodel_value_page", true},
		{linkedValuePath(linkedShellID, linkedValueID), "", "read_submodel_value_page", false},
		{linkedPathsURL(linkedShellID, linkedValueID), "withBlobValue", "read_submodel_value_page", false},
		{linkedValuePath(linkedShellID, linkedValueID), "withBlobValue", "read_submodel_root_paths", false},
		{linkedValuePath(linkedShellID, linkedMissingID), "withBlobValue", "read_submodel_value_page", false},
	} {
		tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": test.path, "identifier": linkedValueID, "shellIdentifier": linkedShellID,
			"elementPath": "", "linkedPathLevel": "deep", "linkedExtent": test.extent, "claims": map[string]string{"sub": "linkedValueMask"}, "subjectKeys": []string{}})
		statement := dialect.From(goqu.Func("basyx_enforcement." + test.function)).Select(goqu.COUNT("*"))
		if test.accepted {
			statement = statement.Select(goqu.Func("json_agg", goqu.I("member_value")))
		}
		q, args, err := statement.ToSQL()
		require.NoError(t, err)
		var data []byte
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(&data)
		require.NoError(t, tx.Rollback())
		if test.accepted {
			require.NoError(t, err)
			require.JSONEq(t, `[null,{"contentType":"text/plain"}]`, string(data))
		} else {
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", test.function, err)
		}
	}
}
