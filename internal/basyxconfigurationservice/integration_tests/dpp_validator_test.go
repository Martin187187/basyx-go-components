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
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

type sequenceEndpoint struct {
	f   *scopeFixture
	url string
}
type sequenceState struct{ seq, shell, meta int64 }

func (s sequenceEndpoint) state(t *testing.T) sequenceState {
	t.Helper()
	var result sequenceState
	require.NoError(t, readRow(t, s.f.db, dialect.From("basyx_resource_revision_seq").Select("last_value"), &result.seq))
	for _, key := range []struct {
		kind, id string
		to       *int64
	}{{"aas", facilityTestID, &result.shell}, {"submodel", facilityTestID + "/submodels/DppMetadata", &result.meta}} {
		require.NoError(t, readRow(t, s.f.db, dialect.From("resource_revision").Select(goqu.COALESCE(goqu.MAX("revision"), -1)).Where(goqu.Ex{"kind": key.kind, "identifier": key.id}), key.to))
	}
	return result
}
func (s sequenceEndpoint) clearHistoricalRevision(t *testing.T, both bool) {
	t.Helper()
	targets := goqu.Ex{"kind": "submodel", "identifier": facilityTestID + "/submodels/DppMetadata"}
	q := dialect.Delete("resource_revision").Where(targets)
	if both {
		q = dialect.Delete("resource_revision").Where(goqu.Or(targets, goqu.Ex{"kind": "aas", "identifier": facilityTestID}))
	}
	statement, args, err := q.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = s.f.db.ExecContext(t.Context(), statement, args...)
	require.NoError(t, err)
}

type sequenceInput struct {
	name    string
	header  string
	value   func(string) string
	status  int
	advance int64
	missing bool
	both    bool
}

func passTag(tag string) string                       { return tag }
func fixedCondition(value string) func(string) string { return func(string) string { return value } }
func verifyDPPSuccessorSequence(t *testing.T, legacy, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	checks := []sequenceInput{
		{name: "stale", header: "If-Match", value: fixedCondition(`"2-dead000000000000"`), status: 412},
		{name: "matched", header: "If-Match", value: passTag, status: 200, advance: 2},
		{name: "unconditional", status: 200, advance: 2},
		{name: "weak match", header: "If-Match", value: func(tag string) string { return "W/" + tag }, status: 412},
		{name: "weak none-match", header: "If-None-Match", value: func(tag string) string { return "W/" + tag }, status: 412},
		{name: "multiple", header: "If-Match", value: func(tag string) string { return `"old",` + tag }, status: 200, advance: 2},
		{name: "wildcard", header: "If-Match", value: fixedCondition("*"), status: 200, advance: 2},
		{name: "wildcard none-match", header: "If-None-Match", value: fixedCondition("*"), status: 412},
		{name: "malformed", header: "If-Match", value: fixedCondition("malformed"), status: 412},
		{name: "absent unconditional", missing: true, status: 200, advance: 1},
		{name: "absent conditional", missing: true, header: "If-Match", value: passTag, status: 200, advance: 2},
		{name: "both absent unconditional", missing: true, both: true, status: 200, advance: 1},
		{name: "both absent conditional", missing: true, both: true, header: "If-Match", value: passTag, status: 200, advance: 2},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			l := legacy.change(t, tc, token)
			r := guarded.change(t, tc, token)
			require.Equal(t, l.Header.Get("ETag"), r.Header.Get("ETag"))
			require.Equal(t, legacy.state(t), guarded.state(t))
		})
	}
}
func (s sequenceEndpoint) change(t *testing.T, tc sequenceInput, token dppToken) testenv.HTTPResult {
	t.Helper()
	if tc.missing {
		s.clearHistoricalRevision(t, tc.both)
	}
	before := s.state(t)
	observed := testenv.DoHTTP(t, http.MethodGet, s.url, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, 200, observed.Status)
	headers := dppHeaders(token, "updateOnly")
	if tc.header != "" {
		headers[tc.header] = tc.value(observed.Header.Get("ETag"))
	}
	response := testenv.DoHTTP(t, http.MethodPatch, s.url, []byte(`{"facilityId":"checked-successor"}`), headers)
	require.Equal(t, tc.status, response.Status, string(response.Body))
	after := s.state(t)
	require.Equal(t, before.seq+tc.advance, after.seq)
	if tc.advance == 0 {
		require.Equal(t, before, after)
	}
	return response
}
