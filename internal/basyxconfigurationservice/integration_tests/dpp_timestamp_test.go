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

const futureDPPStamp = "2090-07-02T03:04:05.123456789Z"

func seedFuturePassports(t *testing.T, base string) {
	t.Helper()
	seedDPPWithHeader(t, base, "urn:pilot:future-facility", "future-1", map[string]any{"facilityId": "original", "lastUpdate": futureDPPStamp})
	seedDPPWithHeader(t, base, "urn:pilot:future-content", "future-2", map[string]any{"facilityId": "original", "lastUpdate": futureDPPStamp, "contentSpecificationIds": []string{compoundSection}, compoundSection: map[string]string{"Measured": "original", "Retained": "original"}})
}

func verifyFuturePassports(t *testing.T, reference, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	for _, tc := range []struct {
		id   string
		body []byte
	}{{"urn:pilot:future-facility", []byte(`{"facilityId":"changed"}`)}, {"urn:pilot:future-content", compoundBody(t, map[string]any{"Measured": "changed"})}} {
		path := "/v1/dpps/" + tc.id
		for _, step := range []struct {
			header string
			status int
		}{{"malformed", 412}, {"", 200}, {"current", 200}} {
			var expected testenv.HTTPResult
			var state []string
			var seq int64
			for _, e := range []sequenceEndpoint{reference, guarded} {
				before := testenv.DoHTTP(t, http.MethodGet, e.url+path, nil, dppHeaders(token, "reviewer"))
				require.Equal(t, 200, before.Status)
				heads := dppHeaders(token, "updateOnly")
				if step.header == "current" {
					heads["If-Match"] = before.Header.Get("ETag")
				} else if step.header != "" {
					heads["If-Match"] = step.header
				}
				response := testenv.DoHTTP(t, http.MethodPatch, e.url+path, tc.body, heads)
				require.Equal(t, step.status, response.Status, string(response.Body))
				after, n := futurePassportState(t, e.f, tc.id)
				if e.f == reference.f {
					expected = response
					state = after
					seq = n
					continue
				}
				require.Equal(t, seq, n)
				require.Equal(t, state, after)
				require.Equal(t, expected.Header.Get("ETag"), response.Header.Get("ETag"))
				if response.Status == 200 {
					require.JSONEq(t, string(expected.Body), string(response.Body))
					var payload map[string]any
					require.NoError(t, json.Unmarshal(response.Body, &payload))
					require.Contains(t, payload["lastUpdate"], "2090-")
				}
			}
		}
	}
}

func futurePassportState(t *testing.T, f *scopeFixture, id string) ([]string, int64) {
	t.Helper()
	q, a, err := dialect.From(goqu.T("submodel").As("s")).Join(goqu.T("submodel_payload").As("p"), goqu.On(goqu.I("s.id").Eq(goqu.I("p.submodel_id")))).Select(goqu.L("?->>'updatedAt'", goqu.I("p.administrative_information_payload"))).Where(goqu.Func("starts_with", goqu.I("s.submodel_identifier"), id+"/submodels/")).Order(goqu.I("s.submodel_identifier").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), q, a...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var stamps []string
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		stamps = append(stamps, v)
	}
	require.NoError(t, rows.Err())
	var seq int64
	require.NoError(t, readRow(t, f.db, dialect.From("basyx_resource_revision_seq").Select("last_value"), &seq))
	return stamps, seq
}
