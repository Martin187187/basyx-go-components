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
	"encoding/json"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const nestedHistoryReplayDocument = `{"submodelElements":[
 {"modelType":"SubmodelElementCollection","value":[{"modelType":"SubmodelElementList","value":[
   {"modelType":"SubmodelElementCollection","value":[{"idShort":"First","modelType":"Property","value":"one"},{"idShort":"Second","modelType":"Property","value":null},{"idShort":"Third","modelType":"Property","value":"three"},{"idShort":"Other","modelType":"Range","value":"other"}]},
   {"modelType":"SubmodelElementCollection","value":[{"modelType":"Property","value":"second parent"}]}
 ]}]},
 {"modelType":"Property","value":"root one"},
 {"modelType":"Property","value":null},
 {"modelType":"SubmodelElementCollection","value":{"0":{"modelType":"Property","value":"old"},"1":{"modelType":"Property","value":"other"}}},
 {"modelType":"SubmodelElementList","value":[{"modelType":"Property","value":"first list member"},{"modelType":"Property","value":"second list member"}]},
 {"modelType":"Property","value":42},
 {"modelType":"Property"}
],"other":{"a/b":"untouched"}}`

func historyPatchOperation(operation, path string, value any) map[string]any {
	return map[string]any{"op": operation, "path": path, "value": value}
}

func replaceHistoryValue(path string, value any) map[string]any {
	return historyPatchOperation("replace", path, value)
}

func evaluateHistoryReplay(t *testing.T, db *sql.DB, function, document string, patch any) (sql.NullString, error) {
	t.Helper()
	payload, err := json.Marshal(patch)
	require.NoError(t, err)
	ds := dialect.Select(goqu.Func("basyx_enforcement."+function, goqu.Cast(goqu.V(document), "jsonb"), goqu.Cast(goqu.V(string(payload)), "jsonb")))
	var result sql.NullString
	err = readRow(t, db, ds, &result)
	return result, err
}

func requireHistoryReplayParity(t *testing.T, db *sql.DB, patch []map[string]any, batched bool) {
	t.Helper()
	candidate, err := evaluateHistoryReplay(t, db, "apply_history_property_diff", nestedHistoryReplayDocument, patch)
	require.NoError(t, err)
	require.Equal(t, batched, candidate.Valid)
	sequential := nestedHistoryReplayDocument
	for _, operation := range patch {
		result, err := evaluateHistoryReplay(t, db, "apply_history_patch_operation", sequential, operation)
		require.NoError(t, err)
		require.True(t, result.Valid)
		sequential = result.String
	}
	replayed, err := evaluateHistoryReplay(t, db, "apply_history_diff", nestedHistoryReplayDocument, patch)
	require.NoError(t, err)
	require.True(t, replayed.Valid)
	require.JSONEq(t, sequential, replayed.String)
	if batched {
		require.JSONEq(t, sequential, candidate.String)
	}
}

func TestDPPHistoryReplayBatchesOnlyDistinctTypedSiblings(t *testing.T) {
	f := newFixture(t)
	const nested = "/submodelElements/0/value/0/value/0/value"
	const list = "/submodelElements/4/value"
	for _, tc := range []struct {
		name    string
		patch   []map[string]any
		batched bool
	}{
		{"root", []map[string]any{replaceHistoryValue("/submodelElements/1/value", nil), replaceHistoryValue("/submodelElements/2/value", "flat")}, true},
		{"collection and list ancestry", []map[string]any{replaceHistoryValue(nested+"/2/value", ""), replaceHistoryValue(nested+"/0/value", nil)}, true},
		{"list siblings", []map[string]any{replaceHistoryValue(list+"/0/value", "changed"), replaceHistoryValue(list+"/1/value", nil)}, true},
		{"repeated index", []map[string]any{replaceHistoryValue(nested+"/0/value", "first change"), replaceHistoryValue(nested+"/0/value", "last change")}, false},
		{"noncanonical index", []map[string]any{replaceHistoryValue(nested+"/00/value", "first change"), replaceHistoryValue(nested+"/+1/value", "second")}, false},
		{"mixed parents", []map[string]any{replaceHistoryValue(nested+"/0/value", nil), replaceHistoryValue(list+"/0/value", "other parent")}, false},
		{"structural change", []map[string]any{historyPatchOperation("add", nested+"/0", map[string]string{"modelType": "Property", "value": "inserted"}), replaceHistoryValue(nested+"/1/value", "old index zero")}, false},
		{"escaped unrelated pointer", []map[string]any{replaceHistoryValue(nested+"/0/value", nil), replaceHistoryValue("/other/a~1b", "escaped")}, false},
		{"incompatible container", []map[string]any{replaceHistoryValue("/submodelElements/3/value/0/value", "one"), replaceHistoryValue("/submodelElements/3/value/1/value", "two")}, false},
		{"incompatible element", []map[string]any{replaceHistoryValue(nested+"/0/value", nil), replaceHistoryValue(nested+"/3/value", "existing non-Property")}, false},
		{"incompatible prior value", []map[string]any{replaceHistoryValue("/submodelElements/1/value", "one"), replaceHistoryValue("/submodelElements/5/value", nil)}, false},
		{"incompatible new value", []map[string]any{replaceHistoryValue(nested+"/0/value", 123), replaceHistoryValue(nested+"/1/value", nil)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) { requireHistoryReplayParity(t, f.db, tc.patch, tc.batched) })
	}
}

func TestDPPHistoryReplayKeepsSequentialErrors(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		firstPath string
		path      string
		code      string
	}{
		{"/submodelElements/1/value", "/submodelElements/6/value", "HISTORY-JSONPATCH-TARGET"},
		{"/submodelElements/1/value", "/submodelElements/99/value", "HISTORY-JSONPATCH-ARRAYINDEX"},
		{"/submodelElements/0/value/99/value/0/value", "/submodelElements/0/value/99/value/1/value", "HISTORY-JSONPATCH-ARRAYINDEX"},
		{"/submodelElements/1/value", "/submodelElements/0/value/0/~2", "HISTORY-JSONPATCH-BADPOINTER"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			patch := []map[string]any{replaceHistoryValue(tc.firstPath, "valid"), replaceHistoryValue(tc.path, nil)}
			candidate, err := evaluateHistoryReplay(t, f.db, "apply_history_property_diff", nestedHistoryReplayDocument, patch)
			require.NoError(t, err)
			require.False(t, candidate.Valid)
			_, err = evaluateHistoryReplay(t, f.db, "apply_history_diff", nestedHistoryReplayDocument, patch)
			require.True(t, common.IsPostgresErrorCode(err, "22000"), "%v", err)
			require.ErrorContains(t, err, tc.code)
		})
	}
}

func TestDPPHistoryHashMatchesWriterForArchivedPropertyShapes(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name, payload string
	}{
		{"compact strings", `{"submodelElements":[{"idShort":"Prop<&>","modelType":"Property","value":"β\u2028\n\"\\","valueType":"xs:string"}]}`},
		{"missing versus null", `{"nodes":[{"idShort":"Empty","modelType":"Property","value":null,"valueType":"xs:string"},{"idShort":"Absent","modelType":"Property","valueType":"xs:string"}]}`},
		{"nested and optional fields", `{"submodelElements":[{"idShort":"Collection","modelType":"SubmodelElementCollection","value":[{"idShort":"Simple","modelType":"Property","value":"plain","valueType":"xs:string"},{"idShort":"Extra","modelType":"Property","value":"with category","valueType":"xs:string","category":"note"}]}]}`},
		{"non-string Property", `{"submodelElements":[{"idShort":"Integer","modelType":"Property","value":"42","valueType":"xs:int"},{"idShort":"Legacy","modelType":"Property","value":42,"valueType":"xs:string"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, err := common.CanonicalJSONHash(json.RawMessage(tc.payload))
			require.NoError(t, err)
			query := dialect.Select(goqu.Func("basyx_enforcement.history_json_digest", goqu.Cast(goqu.V(tc.payload), "jsonb")))
			var actual string
			require.NoError(t, readRow(t, f.db, query, &actual))
			require.Equal(t, expected, actual)
		})
	}
}
