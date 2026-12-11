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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func verifyMetadataOnlyCreates(t *testing.T, reference, guarded sequenceEndpoint, token dppToken, actor string) {
	t.Helper()
	for _, test := range []struct {
		name   string
		value  any
		status int
	}{
		{"omitted", nil, 201}, {"empty", []string{}, 201}, {"one", []string{"urn:spec:S"}, 201},
		{"ordered", []string{"urn:spec:Z", "  ID  ", "urn:spec:A", "urn:spec:Z", "識別子"}, 201},
		{"null", nil, 400}, {"scalar", "urn:spec:S", 400}, {"blank", []string{"\u2003\u00a0"}, 400},
		{"mixed_types", []any{"urn:spec:S", 42}, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := "urn:pilot:metadata-create:" + actor + ":" + test.name
			var doc map[string]any
			require.NoError(t, json.Unmarshal(createDPPDocument(t, id), &doc))
			delete(doc, compoundSection)
			delete(doc, "contentSpecificationIds")
			if test.name != "omitted" {
				doc["contentSpecificationIds"] = test.value
			}
			raw, err := json.Marshal(doc)
			require.NoError(t, err)
			compareCreateRequests(t, reference, guarded, token, actor, raw, nil, test.status)
			if test.status != http.StatusCreated {
				requireNoCreatedPassport(t, reference.f.db, id)
				requireNoCreatedPassport(t, guarded.f.db, id)
				return
			}
			headers := dppHeaders(token, "reviewer")
			path := "/v1/dpps/" + id
			want := testenv.DoHTTP(t, http.MethodGet, reference.url+path, nil, headers)
			got := testenv.DoHTTP(t, http.MethodGet, guarded.url+path, nil, headers)
			assertCreateResponses(t, want, got, http.StatusOK)
			require.Equal(t, want.Body, got.Body)
			var saved map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(got.Body, &saved))
			items, _ := test.value.([]string)
			if len(items) == 0 {
				require.NotContains(t, saved, "contentSpecificationIds")
			} else {
				var values []string
				require.NoError(t, json.Unmarshal(saved["contentSpecificationIds"], &values))
				require.Equal(t, items, values)
			}
			headers["If-None-Match"] = got.Header.Get("ETag")
			for _, endpoint := range []sequenceEndpoint{reference, guarded} {
				cached := testenv.DoHTTP(t, http.MethodGet, endpoint.url+path, nil, headers)
				require.Equal(t, http.StatusNotModified, cached.Status)
				require.Empty(t, cached.Body)
				verifyCreatedSpecificationList(t, endpoint.f, id, items)
			}
		})
	}
}

func verifyCreatedSpecificationList(t *testing.T, fixture *scopeFixture, id string, values []string) {
	t.Helper()
	submodel := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(id + "/submodels/DppMetadata"))
	parent := dialect.From("submodel_element").Select("id").Where(goqu.C("submodel_id").In(submodel), goqu.C("id_short").Eq("contentSpecificationIds"), goqu.C("parent_sme_id").IsNull())
	list := dialect.From("submodel_element_list").Select(goqu.COUNT("*")).Where(goqu.C("id").In(parent), goqu.C("order_relevant").IsFalse(), goqu.C("type_value_list_element").Eq(10), goqu.C("value_type_list_element").Eq(24))
	var count int
	require.NoError(t, readRow(t, fixture.db, list, &count))
	if len(values) == 0 {
		require.Zero(t, count)
		return
	}
	require.Equal(t, 1, count)
	q := dialect.From(goqu.T("submodel_element").As("child")).
		Join(goqu.T("property_element").As("p"), goqu.On(goqu.I("p.id").Eq(goqu.I("child.id")))).
		Join(goqu.T("submodel_element_semantic_id_reference_key").As("sem"), goqu.On(goqu.I("sem.reference_id").Eq(goqu.I("child.id")))).
		Where(goqu.I("child.parent_sme_id").In(parent), goqu.I("child.submodel_id").In(submodel), goqu.I("child.depth").Eq(1),
			goqu.I("child.root_sme_id").Eq(goqu.I("child.parent_sme_id")), goqu.I("p.value_type").Eq(24), goqu.I("sem.position").Eq(0),
			goqu.I("sem.value").Eq("https://admin-shell.io/idta/cds/contentSpecificationId/1")).
		Order(goqu.I("child.position").Asc()).Select(goqu.I("p.value_text"))
	query, args, err := q.Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := fixture.db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var stored []string
	for rows.Next() {
		var item string
		require.NoError(t, rows.Scan(&item))
		stored = append(stored, item)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, values, stored)
}
