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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const scalarDPPID = "urn:pilot:typed-resource"
const scalarSection = "https://example.test/sections/v1%literal"
const scalarRoute = "/v1/dpps/" + scalarDPPID + "/elements/"

type dppScalarSample struct {
	IDShort   string  `json:"idShort"`
	ValueType string  `json:"valueType"`
	Value     *string `json:"value"`
}

func loadDPPScalars(t *testing.T) []dppScalarSample {
	t.Helper()
	data, err := os.ReadFile("testdata/dpp_element_scalars.json")
	require.NoError(t, err)
	var rows []dppScalarSample
	require.NoError(t, json.Unmarshal(data, &rows))
	require.Len(t, rows, 50)
	return rows
}

func scalarElementReadRules(t *testing.T) []map[string]any {
	t.Helper()
	var values, references []string
	for _, row := range loadDPPScalars(t) {
		values = append(values, "$sme."+row.IDShort+"#value")
		references = append(references, "$sme."+row.IDShort+"#semanticId")
	}
	return []map[string]any{elementReadTestRule("scalarRead", scalarRoute+"*"), elementReadTestRule("scalarHidden", scalarRoute+"*", values...), elementReadTestRule("scalarSemantic", scalarRoute+"*", references...)}
}

func seedDPPScalarElements(t *testing.T, endpoint string, f *scopeFixture) {
	t.Helper()
	seedDPPWithHeader(t, endpoint, scalarDPPID, "product-scalars", map[string]any{"facilityId": "origin", "contentSpecificationIds": []string{scalarSection}, scalarSection: map[string]string{"Retained": "value"}})
	var content string
	q := dialect.From("submodel").Select("submodel_identifier").Where(goqu.Func("starts_with", goqu.C("submodel_identifier"), scalarDPPID+"/submodels/"), goqu.C("id_short").Neq("DppMetadata"))
	require.NoError(t, readRow(t, f.db, q, &content))
	api := startPolicyService(t, processBinary(t, "submodelrepositoryservice"), []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String()})
	endpoint = api + "/submodels/" + base64.RawURLEncoding.EncodeToString([]byte(content)) + "/submodel-elements"
	for _, row := range loadDPPScalars(t) {
		sample := map[string]any{"modelType": "Property", "idShort": row.IDShort, "valueType": row.ValueType, "semanticId": map[string]any{"type": "ExternalReference", "keys": []map[string]string{{"type": "GlobalReference", "value": "urn:example:" + row.IDShort}}}}
		if row.Value != nil {
			sample["value"] = *row.Value
		}
		raw, err := json.Marshal(sample)
		require.NoError(t, err)
		result := testenv.DoHTTP(t, http.MethodPost, endpoint, raw, nil)
		require.Equal(t, 201, result.Status, "%s: %s", row.IDShort, result.Body)
	}
}

func verifyDPPScalarElements(t *testing.T, ref, guarded string, token dppToken) {
	t.Helper()
	for _, row := range loadDPPScalars(t) {
		path := scalarRoute + url.PathEscape("$['"+scalarSection+"']['"+row.IDShort+"']")
		for _, rep := range []string{"compressed", "full"} {
			for _, actor := range []string{"scalarRead", "scalarHidden", "scalarSemantic"} {
				t.Run(row.IDShort+"_"+rep+"_"+actor, func(t *testing.T) {
					verifyDPPScalarWire(t, ref, guarded, path+"?representation="+rep, actor, rep, row, token)
				})
			}
		}
	}
}

func verifyDPPScalarWire(t *testing.T, ref, guarded, path, actor, rep string, row dppScalarSample, token dppToken) {
	t.Helper()
	before := readDPPElementResponse(t, ref, path, actor, "", token)
	now := readDPPElementResponse(t, guarded, path, actor, "", token)
	require.Equal(t, 200, before.Status, string(before.Body))
	require.Equal(t, 200, now.Status, string(now.Body))
	require.Equal(t, before.Body, now.Body)
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	require.Equal(t, tag, now.Header.Get("ETag"))
	cached := readDPPElementResponse(t, guarded, path, actor, tag, token)
	require.Equal(t, 304, cached.Status, string(cached.Body))
	require.Empty(t, cached.Body)
	require.Equal(t, tag, cached.Header.Get("ETag"))
	switch {
	case rep == "full":
		var full map[string]string
		require.NoError(t, json.Unmarshal(now.Body, &full))
		require.Equal(t, "xsd:"+strings.TrimPrefix(row.ValueType, "xs:"), full["valueDataType"])
		require.Equal(t, actor != "scalarSemantic", full["dictionaryReference"] != "")
		if actor == "scalarHidden" {
			require.Empty(t, full["value"])
		}
	case actor == "scalarHidden":
		require.Empty(t, now.Body)
	case row.IDShort == "Big" || row.IDShort == "Scale":
		require.NotNil(t, row.Value)
		require.Equal(t, *row.Value+"\n", string(now.Body))
	}
}
