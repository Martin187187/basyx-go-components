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
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	dppapi "github.com/eclipse-basyx/basyx-go-components/pkg/dppapiservice/go"
	"github.com/stretchr/testify/require"
)

const elementDPPID = "urn:pilot:existing-dpp-element"
const elementDPPRoute = "/v1/dpps/" + elementDPPID
const decoratedElement = `{
	"idShort":"Pressure","modelType":"Property","value":"initial","valueType":"xs:string",
	"category":"MEASURED","displayName":[{"language":"en","text":"Reading"}],
	"semanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:example:pressure"}]},
	"valueId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:example:unit:bar"}]}
}`

func elementContentIdentifier(t *testing.T, f *scopeFixture) string {
	t.Helper()
	query := dialect.From("submodel").Select("submodel_identifier").Where(
		goqu.Func("starts_with", goqu.C("submodel_identifier"), elementDPPID+"/submodels/"),
		goqu.C("id_short").Neq("DppMetadata"),
	)
	var id string
	require.NoError(t, readRow(t, f.db, query, &id))
	return id
}

func decorateElementOverHTTP(t *testing.T, f *scopeFixture) {
	t.Helper()
	api := startPolicyService(t, processBinary(t, "submodelrepositoryservice"), []string{
		"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String(),
	})
	id := base64.RawURLEncoding.EncodeToString([]byte(elementContentIdentifier(t, f)))
	path := api + "/submodels/" + id + "/submodel-elements/Pressure"
	response := testenv.DoHTTP(t, http.MethodPut, path, []byte(decoratedElement), nil)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, response.Status, string(response.Body))
	stored := testenv.DoHTTP(t, http.MethodGet, path, nil, nil)
	require.Equal(t, http.StatusOK, stored.Status)
	require.JSONEq(t, decoratedElement, string(stored.Body))
}

func assertElementMetadata(t *testing.T, f *scopeFixture, value string, keepValueID bool) {
	t.Helper()
	backend, err := sm.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	element, err := backend.GetSubmodelElement(ctx, elementContentIdentifier(t, f), "Pressure", true, "deep")
	require.NoError(t, err)
	actual, err := jsonization.ToJsonable(element)
	require.NoError(t, err)
	var expected map[string]any
	require.NoError(t, json.Unmarshal([]byte(decoratedElement), &expected))
	expected["value"] = value
	if !keepValueID {
		delete(expected, "valueId")
	}
	want, err := json.Marshal(expected)
	require.NoError(t, err)
	got, err := json.Marshal(actual)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))
}

func elementPatchTestRules() []map[string]any {
	const path = elementDPPRoute + "/elements/*"
	var rules []map[string]any
	for _, spec := range []struct{ actor, fragment string }{
		{"restoredElement", "$sme.Pressure#value"}, {"elementMasked", "$sme.Pressure#value"}, {"elementOther", "$sme.Retained#value"},
		{"elementUnion", "$sme.Pressure#value"}, {"elementUnion", ""},
	} {
		var masks []string
		if spec.fragment != "" {
			masks = append(masks, spec.fragment)
		}
		rule := elementReadTestRule(spec.actor, path, masks...)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		rules = append(rules, rule)
	}
	return rules
}

type elementPatchCase struct {
	name, subject, value, condition string
	status                          int
	hidden                          bool
	rawBody                         string
}

func verifySelectedElementPatch(t *testing.T, legacy, guarded sequenceEndpoint, token dppToken) {
	t.Helper()
	for _, tc := range []elementPatchCase{
		{name: "read_only_subject", subject: "reviewer", value: "denied", condition: "*", status: 403},
		{name: "stale_precondition", subject: "updateOnly", value: "stale", condition: `"stale"`, status: 412},
		{name: "update_only_subject", subject: "updateOnly", value: "updated", condition: "*", status: 200},
		{name: "hidden_response", subject: "elementMasked", value: "private", condition: "*", status: 200, hidden: true},
		{name: "sibling_filter", subject: "elementOther", value: "sibling", status: 200},
		{name: "overlapping_grants", subject: "elementUnion", value: "union", condition: "*", status: 200},
		{name: "unchanged_value", subject: "updateOnly", value: "union", condition: "*", status: 200},
		{name: "null_value", subject: "updateOnly", condition: "*", status: 200, rawBody: "null"},
		{name: "one_mib_string", subject: "updateOnly", value: strings.Repeat("x", 1<<20), condition: "*", status: 200},
		{name: "first_decoded_json_value", subject: "updateOnly", value: "méasure", condition: "*", status: 200, rawBody: `"m\u00e9asure" "second value"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := exerciseElementPatch(t, legacy, token, tc)
			got := exerciseElementPatch(t, guarded, token, tc)
			require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
			require.Equal(t, want.Header.Get("Content-Type"), got.Header.Get("Content-Type"))
			if want.Status == http.StatusOK {
				require.Equal(t, want.Body, got.Body)
			}
		})
	}
	t.Run("invalid_or_missing_path", func(t *testing.T) {
		want := rejectedElementPatchPaths(t, legacy.url, token)
		got := rejectedElementPatchPaths(t, guarded.url, token)
		require.Equal(t, want, got)
	})
}

func rejectedElementPatchPaths(t *testing.T, base string, token dppToken) []dppapi.Message {
	t.Helper()
	observe := func() testenv.HTTPResult {
		result := testenv.DoHTTP(t, http.MethodGet, base+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		return result
	}
	initial := observe()
	var messages []dppapi.Message
	for _, tc := range []struct {
		path, code string
		status     int
	}{
		{"not-a-normalized-path", "DPP-ELEMPATH-INVALID", http.StatusBadRequest},
		{"$['unknown']['Pressure']", "DPP-ELEMPATH-NOTFOUND", http.StatusNotFound},
		{"$['" + compoundSection + "']['Unknown']", "DPP-ERROR-UNKNOWN", http.StatusNotFound},
	} {
		endpoint := base + elementDPPRoute + "/elements/" + url.PathEscape(tc.path)
		result := testenv.DoHTTP(t, http.MethodPatch, endpoint, []byte(`"unchanged"`), dppHeaders(token, "updateOnly"))
		require.Equal(t, tc.status, result.Status, string(result.Body))
		require.Empty(t, result.Header.Get("ETag"))
		var failure dppapi.Result
		require.NoError(t, json.Unmarshal(result.Body, &failure))
		require.Len(t, failure.Messages, 1)
		message := failure.Messages[0]
		require.Equal(t, tc.code, message.Code)
		require.False(t, message.Timestamp.IsZero())
		message.Timestamp = time.Time{}
		messages = append(messages, message)
	}
	final := observe()
	require.Equal(t, initial.Body, final.Body)
	require.Equal(t, initial.Header.Get("ETag"), final.Header.Get("ETag"))
	return messages
}

func elementPatchPath() string {
	return elementDPPRoute + "/elements/" + url.PathEscape("$['"+compoundSection+"']['Pressure']")
}

func exerciseElementPatch(t *testing.T, service sequenceEndpoint, token dppToken, tc elementPatchCase) testenv.HTTPResult {
	t.Helper()
	observe := func() testenv.HTTPResult {
		answer := testenv.DoHTTP(t, http.MethodGet, service.url+elementDPPRoute, nil, dppHeaders(token, "reviewer"))
		require.Equal(t, http.StatusOK, answer.Status, string(answer.Body))
		return answer
	}
	before := observe()
	originalAdmin := elementContentAdmin(t, service.f)
	headers := dppHeaders(token, tc.subject)
	if tc.condition != "" {
		headers["If-Match"] = tc.condition
	}

	body, err := json.Marshal(tc.value)
	require.NoError(t, err)
	requestBody := body
	if tc.rawBody != "" {
		requestBody = []byte(tc.rawBody)
	}
	res := testenv.DoHTTP(t, http.MethodPatch, service.url+elementPatchPath(), requestBody, headers)
	require.Equal(t, tc.status, res.Status, string(res.Body))
	after := observe()
	require.Equal(t, originalAdmin, elementContentAdmin(t, service.f))
	if res.Status != http.StatusOK {
		require.Equal(t, before.Body, after.Body)
		require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
		assertElementMetadata(t, service.f, "initial", true)
		return res
	}
	require.NotEqual(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	if tc.hidden {
		require.Empty(t, res.Body)
	} else {
		require.JSONEq(t, string(body), string(res.Body))
	}
	var doc map[string]any
	require.NoError(t, json.Unmarshal(after.Body, &doc))
	require.Equal(t, map[string]any{"Pressure": tc.value, "Retained": "unchanged"}, doc[compoundSection])
	assertElementMetadata(t, service.f, tc.value, false)
	return res
}

func elementContentAdmin(t *testing.T, f *scopeFixture) string {
	t.Helper()
	var stored string
	q := dialect.From(goqu.T("submodel_payload").As("p")).Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("s.id").Eq(goqu.I("p.submodel_id")))).
		Select(goqu.I("p.administrative_information_payload")).Where(goqu.Func("starts_with", goqu.I("s.submodel_identifier"), elementDPPID+"/submodels/"), goqu.I("s.id_short").Neq("DppMetadata"))
	require.NoError(t, readRow(t, f.db, q, &stored))
	return stored
}

func verifyElementConditionalRace(t *testing.T, first, second string, token dppToken) {
	t.Helper()
	reader := dppHeaders(token, "reviewer")
	before := testenv.DoHTTP(t, http.MethodGet, first+elementDPPRoute, nil, reader)
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	headers := dppHeaders(token, "updateOnly")
	headers["If-Match"] = before.Header.Get("ETag")
	accepted := raceDPPConditionalWrites(t, []dppConditionalRequest{
		{first + elementPatchPath(), []byte(`"first"`)},
		{second + elementPatchPath(), []byte(`"second"`)},
	}, headers)
	var value string
	require.NoError(t, json.Unmarshal(accepted.Body, &value))
	after := testenv.DoHTTP(t, http.MethodGet, first+elementDPPRoute, nil, reader)
	require.Equal(t, http.StatusOK, after.Status, string(after.Body))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(after.Body, &doc))
	require.Equal(t, map[string]any{"Pressure": value, "Retained": "unchanged"}, doc[compoundSection])
	require.Contains(t, after.Header.Get("ETag"), strings.Trim(accepted.Header.Get("ETag"), `"`))
}
