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
