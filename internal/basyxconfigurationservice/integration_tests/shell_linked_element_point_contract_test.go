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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const linkedCount = "LinkedMeasurements.Count"

var linkedElementPointFormats = []string{"", "metadata", "value", "reference", "path"}

func linkedElementPointPath(shell, target, element, representation string) string {
	path := linkedElementPagePath(shell, target, "") + "/" + element
	if representation != "" {
		path += "/$" + representation
	}
	return path
}

func linkedElementPointRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	point := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, "")
	collectionPaths := linkedElementPointPath(linkedShellID, linkedValueID, "LinkedMeasurements", "path")
	rules := []map[string]any{
		elementReadTestRule("linkedPointMasked", parent),
		elementReadTestRule("linkedPointMasked", point, "$sme#value"),
		elementReadTestRule("linkedPointMasked", collectionPaths, "$sme.LinkedMeasurements#value"),
	}
	for _, format := range linkedElementPointFormats {
		target := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, format)
		rules = append(rules, elementReadTestRule("linkedPointTargetOnly", target), elementReadTestRule("linkedMaskedParent", target))
	}
	return rules
}

func verifyLinkedElementPoints(t *testing.T, guarded bool, clients ...environmentReadClient) {
	t.Helper()
	for _, api := range clients {
		for _, format := range linkedElementPointFormats {
			p := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, format)
			verifyLinkedReadValidators(t, api, "linkedAll", p)
			checkLinkedReferenceStage(t, api, "linkedPointTargetOnly", p, http.StatusForbidden, "")
			unlinked := linkedElementPointPath(linkedShellID, linkedOtherID, linkedCount, format)
			checkLinkedReferenceStage(t, api, "linkedAll", unlinked, http.StatusNotFound, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
			maskedParent := api.request(t, "linkedMaskedParent", http.MethodGet, p, nil, "")
			require.Equal(t, http.StatusOK, maskedParent.Status, string(maskedParent.Body))
		}
		verifyLinkedElementPointValues(t, api)
		verifyLinkedElementPointParameters(t, api)
		if guarded {
			closed := linkedElementPointPath(linkedShellID, linkedValueID, "LinkedMeasurements", "path")
			resp := api.request(t, "linkedPointMasked", http.MethodGet, closed, nil, "")
			require.Equal(t, http.StatusOK, resp.Status, string(resp.Body))
			require.JSONEq(t, `["LinkedMeasurements"]`, string(resp.Body))
		}
	}
}

func verifyLinkedElementPointValues(t *testing.T, api environmentReadClient) {
	t.Helper()
	path := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, "")
	require.JSONEq(t, `{"modelType":"Property","idShort":"Count","valueType":"xs:int","value":"7"}`,
		string(api.request(t, "linkedAll", http.MethodGet, path, nil, "").Body))
	require.JSONEq(t, `{"modelType":"Property","idShort":"Count","valueType":"xs:int"}`,
		string(api.request(t, "linkedAll", http.MethodGet, path+"/$metadata", nil, "").Body))
	require.JSONEq(t, `7`, string(api.request(t, "linkedAll", http.MethodGet, path+"/$value", nil, "").Body))
	require.JSONEq(t, `["LinkedMeasurements.Count"]`, string(api.request(t, "linkedAll", http.MethodGet, path+"/$path", nil, "").Body))

	masked := api.request(t, "linkedPointMasked", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(masked.Body, &doc))
	require.NotContains(t, doc, "value")

	list := linkedElementPointPath(linkedShellID, linkedValueID, "LinkedReadings[1]", "reference")
	reply := api.request(t, "linkedAll", http.MethodGet, list, nil, "")
	require.Equal(t, http.StatusOK, reply.Status, string(reply.Body))
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:fixture:linked-value-model"},
		{"type":"SubmodelElementList","value":"LinkedReadings"},{"type":"Property","value":"1"}]}`, string(reply.Body))
}

func verifyLinkedElementPointParameters(t *testing.T, api environmentReadClient) {
	t.Helper()
	ref := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, "reference")
	verifyLinkedReadValidators(t, api, "linkedAll", ref+"?level=invalid")
	for _, format := range []string{"", "value", "path"} {
		p := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, format)
		checkLinkedReferenceStage(t, api, "linkedAll", p+"?level=invalid", http.StatusBadRequest, "InvalidLevelParameter")
		unlinked := linkedElementPointPath(linkedShellID, linkedOtherID, linkedCount, format)
		checkLinkedReferenceStage(t, api, "linkedAll", unlinked+"?level=invalid", http.StatusNotFound, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
		if format != "path" {
			checkLinkedReferenceStage(t, api, "linkedAll", p+"?extent=invalid", http.StatusBadRequest, "InvalidExtentParameter")
		}
	}
}

func verifyLinkedElementPointBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	role := f.service(t, f.protected, "alpha")
	for _, test := range []struct {
		name, shell, target, element, representation string
		wantRows                                     int
	}{
		{"exact", linkedShellID, linkedValueID, linkedCount, "", 1},
		{"wrong shell", "urn:fixture:no-shell", linkedValueID, linkedCount, "", 0},
		{"different element", linkedShellID, linkedValueID, "LinkedReadings[0]", "", 0},
		{"different projection", linkedShellID, linkedValueID, linkedCount, "path", 0},
		{"unlinked Submodel", linkedShellID, linkedOtherID, linkedCount, "", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { require.NoError(t, tx.Rollback()) }()
			path := linkedElementPointPath(linkedShellID, test.target, linkedCount, test.representation)
			bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET",
				"path": path, "identifier": test.target, "shellIdentifier": test.shell, "elementPath": linkedCount,
				"claims": map[string]string{"sub": "linkedAll"}, "subjectKeys": []string{}})
			q, args, err := dialect.From(goqu.Func("basyx_enforcement.read_element", test.target, test.element, false)).
				Select(goqu.COUNT("*")).Prepared(true).ToSQL()
			require.NoError(t, err)
			var rows int
			require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&rows))
			require.Equal(t, test.wantRows, rows)
		})
	}
}
