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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/rlspv"
	"github.com/stretchr/testify/require"
)

func TestSubmodelElementRoutes(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name, subject, path string
		status              int
		visible, hidden     []string
	}{
		{"submodel list contains authorized trees", "bob", "/submodels", 200,
			[]string{"Temperature", "75", "paging_metadata"}, []string{"ServiceNote", "PurchasePrice", "888"}},
		{"root elements", "bob", elementsPath, 200,
			[]string{"OperatingData", "Temperature", "MaskedReading"}, []string{"ServiceNote", "PurchasePrice"}},
		{"collection", "bob", elementsPath + "/OperatingData", 200,
			[]string{"Temperature", "75"}, []string{"ServiceNote", "PurchasePrice"}},
		{"property", "bob", elementsPath + "/OperatingData.Temperature", 200,
			[]string{"Property", "Temperature", "75"}, nil},
		{"hidden property", "bob", elementsPath + "/OperatingData.ServiceNote", 404, nil, []string{"Bearing"}},
		{"visible property", "alice", elementsPath + "/OperatingData.ServiceNote", 200,
			[]string{"ServiceNote", "Bearing"}, nil},
		{"masked property", "bob", elementsPath + "/OperatingData.MaskedReading", 200,
			[]string{"MaskedReading"}, []string{"888"}},
		{"hidden ancestor", "bob", elementsPath + "/OperatingData.PrivateCollection.RestrictedChild", 404, nil, []string{"123"}},
		{"query uses protected numeric values", "bob", queryPath + "?minValue=1", 200,
			[]string{"Temperature"}, []string{"MaskedReading", "PurchasePrice", "ServiceNote"}},
		{"inaccessible parent", "mallory", countPath, 404, nil, []string{"TechnicalData"}},
		{"unsupported variant", "bob", submodelPath + "/$value", 404, nil, []string{"888"}},
		{"previous standalone endpoint removed", "bob", "/elements", 404, nil, []string{"Temperature"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := f.get(t, tc.subject, tc.path)
			require.Equal(t, tc.status, status, body)
			for _, value := range tc.visible {
				require.Contains(t, body, value)
			}
			for _, value := range tc.hidden {
				require.NotContains(t, body, value)
			}
		})
	}
	t.Run("masked values are omitted in standard SME responses", func(t *testing.T) {
		status, body := f.get(t, "bob", elementsPath+"/OperatingData.MaskedReading")
		require.Equal(t, 200, status)
		var property map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &property))
		require.NotContains(t, property, "value")
	})
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method+" has no legacy fallback", func(t *testing.T) {
			request, err := http.NewRequestWithContext(t.Context(), method, f.api.URL+submodelPath, nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", "Bearer "+f.token(t, "alice", nil))
			response, err := http.DefaultClient.Do(request)
			require.NoError(t, err)
			defer func() { require.NoError(t, response.Body.Close()) }()
			require.Equal(t, http.StatusMethodNotAllowed, response.StatusCode)
		})
	}
}

func TestElementLimitAppliesPerReturnedTree(t *testing.T) {
	f := newFixture(t)
	seedReadModel(t, f.admin, "urn:rlspv:batch:one", 510)
	seedReadModel(t, f.admin, "urn:rlspv:batch:two", 510)
	seedReadModel(t, f.admin, "urn:rlspv:batch:empty", 0)

	status, body := f.get(t, "alice", "/submodels")
	require.Equal(t, http.StatusOK, status, body)
	var page struct {
		Result []rlspv.Submodel
	}
	require.NoError(t, json.Unmarshal([]byte(body), &page))
	elementCounts := make(map[string]int, len(page.Result))
	for _, item := range page.Result {
		require.NotNil(t, item.Elements)
		elementCounts[item.ID] = len(item.Elements)
	}
	for _, id := range []string{"urn:rlspv:batch:one", "urn:rlspv:batch:two"} {
		require.Contains(t, elementCounts, id)
		require.Equal(t, 510, elementCounts[id])
	}
	require.Contains(t, elementCounts, "urn:rlspv:batch:empty")
	require.Zero(t, elementCounts["urn:rlspv:batch:empty"])

	const wideID = "urn:rlspv:batch:wide"
	seedReadModel(t, f.admin, wideID, 1001)
	path := "/submodels/" + base64.RawURLEncoding.EncodeToString([]byte(wideID))
	status, body = f.get(t, "alice", path+"/submodel-elements/Property1001")
	require.Equal(t, http.StatusOK, status, body)
	require.JSONEq(t, `{"modelType":"Property","idShort":"Property1001","valueType":"xs:double","value":"75"}`, body)
	status, _ = f.get(t, "alice", path+"/submodel-elements/Property1002")
	require.Equal(t, http.StatusNotFound, status)
	status, _ = f.get(t, "alice", path)
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
	status, _ = f.get(t, "alice", "/submodels")
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
}

func seedReadModel(t *testing.T, db *sql.DB, id string, count int) {
	t.Helper()
	pg := goqu.Dialect("postgres")
	var submodelID int64
	readInsertResult(t, db, pg.Insert("submodel").Rows(goqu.Record{"submodel_identifier": id}).
		Returning("id"), &submodelID)
	t.Cleanup(func() {
		execDataset(t, db, pg.Delete("submodel").Where(goqu.Ex{"id": submodelID}))
	})
	metadata := goqu.Record{
		"submodel_id": submodelID, "tenant_id": "Acme", "plant": "Berlin",
		"classification": 0, "value_classification": 0,
	}
	var rootID string
	readInsertResult(t, db, pg.Insert("basyx_rls.resource").Rows(metadata).Returning("auth_id"), &rootID)
	name := goqu.Func("concat", "Property", goqu.C("n"))
	series := pg.From(goqu.Func("generate_series", 1, count).As("n"))
	execDataset(t, db, pg.Insert("submodel_element").Cols("submodel_id", "id_short", "idshort_path", "model_type").
		FromQuery(series.Select(goqu.V(submodelID), name, name, goqu.V(11))))
	inserted := pg.From("submodel_element").Where(goqu.Ex{"submodel_id": submodelID})
	execDataset(t, db, pg.Insert("property_element").Cols("id", "value_type", "value_num").
		FromQuery(inserted.Select("id", goqu.V(7), goqu.V(75))))
	execDataset(t, db, pg.Insert("basyx_rls.resource").
		Cols("submodel_id", "sme_id", "parent_auth_id", "tenant_id", "plant", "classification", "value_classification").
		FromQuery(inserted.Select("submodel_id", "id", goqu.V(rootID), goqu.V("Acme"),
			goqu.V("Berlin"), goqu.V(0), goqu.V(0))))
}

func readInsertResult(t *testing.T, db *sql.DB, insert *goqu.InsertDataset, destination any) {
	t.Helper()
	query, args, err := insert.ToSQL()
	require.NoError(t, err)
	require.NoError(t, db.QueryRowContext(t.Context(), query, args...).Scan(destination))
}
