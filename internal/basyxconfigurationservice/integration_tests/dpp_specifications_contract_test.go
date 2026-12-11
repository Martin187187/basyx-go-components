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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/doug-martin/goqu/v9/exp"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const specificationDPPID = "urn:pilot:ordered-specifications"

var specificationIDs = []string{"urn:pilot:spec:Z", "urn:pilot:spec:A", "urn:pilot:spec:Z", "識別子"}

var specificationRoutes = []string{"/v1/dppsByProductId/ordered-specifications", "/v1/dpps/" + url.PathEscape(specificationDPPID)}

func requireSpecificationResponse(t *testing.T, legacy, guarded, route, actor string, status int, headers map[string]string) {
	t.Helper()
	original := testenv.DoHTTP(t, http.MethodGet, legacy+route, nil, headers)
	observed := testenv.DoHTTP(t, http.MethodGet, guarded+route, nil, headers)
	if status != http.StatusOK {
		require.Equal(t, status, original.Status, string(original.Body))
		require.Equal(t, status, observed.Status, string(observed.Body))
		require.Equal(t, directDPPError(t, original.Body), directDPPError(t, observed.Body))
		return
	}
	require.Equal(t, http.StatusOK, original.Status, string(original.Body))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(original.Body, &doc))
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	require.JSONEq(t, string(original.Body), string(observed.Body))
	if actor == "listMask" {
		require.NotContains(t, doc, "contentSpecificationIds")
	} else {
		var header struct {
			IDs []string `json:"contentSpecificationIds"`
		}
		require.NoError(t, json.Unmarshal(observed.Body, &header))
		require.Equal(t, specificationIDs, header.IDs)
	}
	if actor == "masked" {
		require.NotContains(t, doc, "economicOperatorId")
	}
	etag := original.Header.Get("ETag")
	require.Equal(t, etag, observed.Header.Get("ETag"))
	if strings.HasPrefix(route, "/v1/dppsByProductId/") {
		require.Empty(t, etag)
		return
	}
	require.NotEmpty(t, etag)
	require.Equal(t, string(original.Body), string(observed.Body))
	headers["If-None-Match"] = etag
	for _, base := range []string{legacy, guarded} {
		response := testenv.DoHTTP(t, http.MethodGet, base+route, nil, headers)
		require.Equal(t, http.StatusNotModified, response.Status)
		require.Empty(t, response.Body)
	}
}

func verifySpecificationHeader(t *testing.T, legacy, guarded string, token func(string, string, time.Time) string) {
	t.Helper()
	for _, route := range specificationRoutes {
		for _, representation := range []string{"compressed", "full"} {
			for _, tc := range []struct {
				actor  string
				status int
			}{
				{"viewer", 200}, {"masked", 200}, {"listMask", 200}, {"listMaskAdmin", 200}, {"bothadmin", 200},
				{"shelladmin", 404}, {"ungranted", 403}, {"cross", 403}, {"hideAllValues", 404},
			} {
				t.Run("ordered_specifications/"+route+"/"+representation+"/"+tc.actor, func(t *testing.T) {
					headers := map[string]string{"Authorization": "Bearer " + token(tc.actor, "passport", time.Now().Add(time.Hour))}
					requireSpecificationResponse(t, legacy, guarded, route+"?representation="+representation, tc.actor, tc.status, headers)
				})
			}
		}
	}
}

func specificationNode(path string) *goqu.SelectDataset {
	target := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(specificationDPPID + "/submodels/DppMetadata"))
	return dialect.From("submodel_element").Select("id").Where(goqu.C("submodel_id").In(target), goqu.C("idshort_path").Eq(path))
}

func requireSpecificationRows(t *testing.T, f *scopeFixture, q exp.SQLExpression, expected int) {
	t.Helper()
	statement, args, err := q.ToSQL()
	require.NoError(t, err)
	changed, err := f.db.ExecContext(t.Context(), statement, args...)
	require.NoError(t, err)
	count, err := changed.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, expected, count)
}

func verifyEmptySpecificationList(t *testing.T, legacy, migrated *scopeFixture, reference, guarded, token string) {
	t.Helper()
	for _, f := range []*scopeFixture{legacy, migrated} {
		change := dialect.Delete("submodel_element").Where(goqu.C("parent_sme_id").In(specificationNode("contentSpecificationIds"))).Prepared(true)
		requireSpecificationRows(t, f, change, len(specificationIDs))
	}
	headers := map[string]string{"Authorization": "Bearer " + token}
	for _, path := range specificationRoutes {
		original := testenv.DoHTTP(t, http.MethodGet, reference+path, nil, headers)
		response := testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, headers)
		require.Equal(t, http.StatusOK, original.Status, string(original.Body))
		require.Equal(t, original.Status, response.Status, string(response.Body))
		require.JSONEq(t, string(original.Body), string(response.Body))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(response.Body, &doc))
		require.NotContains(t, doc, "contentSpecificationIds")
		require.Equal(t, original.Header.Get("ETag"), response.Header.Get("ETag"))
	}
}

func verifyMalformedSpecification(t *testing.T, legacy, migrated *scopeFixture, reference, guarded string, token func(string, string, time.Time) string) {
	t.Helper()
	for _, f := range []*scopeFixture{legacy, migrated} {
		change := dialect.Update("property_element").Set(goqu.Record{"value_text": "\u2003\u00a0"}).Where(goqu.C("id").In(specificationNode("contentSpecificationIds[1]"))).Prepared(true)
		requireSpecificationRows(t, f, change, 1)
	}
	headers := map[string]string{"Authorization": "Bearer " + token("viewer", "passport", time.Now().Add(time.Hour))}
	masked := map[string]string{"Authorization": "Bearer " + token("listMask", "passport", time.Now().Add(time.Hour))}
	for _, path := range specificationRoutes {
		original := testenv.DoHTTP(t, http.MethodGet, reference+path, nil, headers)
		require.Equal(t, http.StatusInternalServerError, original.Status, string(original.Body))
		response := testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, headers)
		require.Equal(t, http.StatusServiceUnavailable, response.Status, string(response.Body))
		require.NotContains(t, string(response.Body), specificationIDs[0])
		original = testenv.DoHTTP(t, http.MethodGet, reference+path, nil, masked)
		response = testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, masked)
		require.Equal(t, http.StatusOK, original.Status, string(original.Body))
		require.Equal(t, original.Status, response.Status, string(response.Body))
		require.JSONEq(t, string(original.Body), string(response.Body))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(response.Body, &doc))
		require.NotContains(t, doc, "contentSpecificationIds")
		require.Equal(t, original.Header.Get("ETag"), response.Header.Get("ETag"))
	}
}
