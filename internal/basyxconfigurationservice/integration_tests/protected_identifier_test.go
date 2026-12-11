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
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const identifierPolicy = `{"AllAccessPermissionRules":{"rules":[
{"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},
"OBJECTS":[{"ROUTE":"/query/submodels"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"all"}]}},
{"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},
"OBJECTS":[{"ROUTE":"/query/submodels"}],"FORMULA":{"$and":[{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"scoped"}]},{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]}]}}]}}`

func queryFieldEquals(field, value string) map[string]any {
	return map[string]any{"$eq": []any{map[string]string{"$field": field}, map[string]string{"$strVal": value}}}
}

func resourceQueryBody(t *testing.T, root string, ids []string, name string) string {
	t.Helper()
	matches := make([]any, 0, len(ids))
	for _, id := range ids {
		matches = append(matches, queryFieldEquals(root+"#id", id))
	}
	condition := map[string]any{"$or": matches}
	if len(ids) == 1 {
		condition = queryFieldEquals(root+"#id", ids[0])
	}
	if name != "" {
		condition = map[string]any{"$and": []any{condition, queryFieldEquals(root+"#idShort", name)}}
	}
	body, err := json.Marshal(map[string]any{"$select": "id", "$condition": condition})
	require.NoError(t, err)
	return string(body)
}

func assertIdentifierResponse(t *testing.T, status int, body []byte, ids []string, next string) {
	t.Helper()
	require.Equal(t, http.StatusOK, status, string(body))
	metadata := map[string]string{"resultType": "Identifier"}
	if next != "" {
		metadata["cursor"] = common.EncodeString(next)
	}
	want, err := json.Marshal(map[string]any{"result": ids, "paging_metadata": metadata})
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(body))
}

func identifierQuery(t *testing.T, ids ...string) string {
	t.Helper()
	return resourceQueryBody(t, "$sm", ids, "")
}

func postIdentifierPage(ctx context.Context, router http.Handler, subject, body, cursor string) *httptest.ResponseRecorder {
	return postRepositoryIdentifierPage(ctx, router, "/query/submodels", subject, body, cursor)
}

func postRepositoryIdentifierPage(ctx context.Context, router http.Handler, route, subject, body, cursor string) *httptest.ResponseRecorder {
	ctx = context.WithValue(ctx, auth.ClaimsKey, auth.Claims{"iss": "page-test", "sub": subject})
	path := route + "?limit=2"
	if cursor != "" {
		path += "&cursor=" + common.EncodeString(cursor)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func TestProtectedIdentifierPagesMatchNormalHTTP(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, reference, protected := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(identifierPolicy), "test")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	body := identifierQuery(t, "model:E", "model:C", "model:B", "model:A", "model:A", "model:D", "model:Missing")
	for _, tc := range []struct {
		subject, cursor string
		want            []string
		next            string
	}{
		{"all", "", []string{"model:A", "model:B"}, "model:C"}, {"all", "model:C", []string{"model:C", "model:D"}, "model:E"},
		{"all", "model:E", []string{"model:E"}, ""}, {"scoped", "", []string{"model:A", "model:D"}, "model:E"},
		{"scoped", "model:E", []string{"model:E"}, ""},
	} {
		want := postIdentifierPage(ctx, reference, tc.subject, body, tc.cursor)
		got := postIdentifierPage(ctx, protected, tc.subject, body, tc.cursor)
		require.Equal(t, http.StatusOK, want.Code, want.Body.String())
		require.Equal(t, want.Code, got.Code, got.Body.String())
		require.JSONEq(t, want.Body.String(), got.Body.String(), tc.subject)
		checkIdentifierPage(t, got, tc.want, tc.next)
	}
	hidden := postIdentifierPage(ctx, protected, "scoped", body, "model:B")
	missing := postIdentifierPage(ctx, protected, "scoped", body, "model:Missing")
	require.Equal(t, http.StatusOK, hidden.Code)
	require.Equal(t, hidden.Code, missing.Code)
	require.JSONEq(t, hidden.Body.String(), missing.Body.String())
	checkIdentifierPage(t, hidden, []string{}, "")
	signed, issuer := verifiedReadActor(t, protected, "scoped")
	g := rebac.Grant{ObjectType: "submodel", Relation: "viewer", SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "scoped"), SubjectIssuer: issuer, SubjectName: "scoped", CreatedBy: "page-test"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq("model:C")), &g.ObjectUUID))
	g.ObjectKey = "submodel:" + g.ObjectUUID
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	checkIdentifierPage(t, postIdentifierPage(ctx, signed, "scoped", body, ""), []string{"model:A", "model:D"}, "model:E")
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), g))
	checkIdentifierPage(t, postIdentifierPage(ctx, signed, "scoped", body, ""), []string{"model:A", "model:C"}, "model:D")
	negated := `{"$condition":{"$not":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]}}}`
	wantNegated := postIdentifierPage(ctx, reference, "all", negated, "")
	gotNegated := postIdentifierPage(ctx, protected, "all", negated, "")
	require.Equal(t, http.StatusOK, wantNegated.Code, wantNegated.Body.String())
	require.Equal(t, http.StatusOK, gotNegated.Code, gotNegated.Body.String())
	requireHTTPBodyParity(t, wantNegated, gotNegated)
	var negatedPage struct {
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(gotNegated.Body.Bytes(), &negatedPage))
	require.Len(t, negatedPage.Result, 2)
	require.Equal(t, "model:B", negatedPage.Result[0].ID)
	require.Equal(t, "model:C", negatedPage.Result[1].ID)
	for _, unknown := range []string{`{"$select":"id","$condition":{"$boolean":true}}`,
		`{"$condition":{"$not":{"$and":[{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]},{"$boolean":true}]}}}`} {
		got := postIdentifierPage(ctx, protected, "all", unknown, "")
		require.Equal(t, http.StatusServiceUnavailable, got.Code, got.Body.String())
		require.NotContains(t, got.Body.String(), "model:A")
	}
	mixed := strings.Replace(identifierPolicy, `"FORMULA":`, `"FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}},"FORMULA":`, 1)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(mixed), "mixed")
	require.NoError(t, err)
	got := postIdentifierPage(ctx, protected, "all", body, "")
	require.Equal(t, http.StatusServiceUnavailable, got.Code, got.Body.String())
}

func checkIdentifierPage(t *testing.T, got *httptest.ResponseRecorder, expected []string, next string) {
	t.Helper()
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	var result common.APIIdentifierQueryResult
	require.NoError(t, json.Unmarshal(got.Body.Bytes(), &result))
	require.Equal(t, expected, result.Result)
	if next == "" {
		require.Empty(t, result.PagingMetadata.Cursor)
		return
	}
	require.Equal(t, common.EncodeString(next), result.PagingMetadata.Cursor)
}

func TestBoundedIdentifierQueryAlsoFiltersIDShort(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(identifierPolicy), "bounded-idshort")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	const ids = `{"$or":[{"$eq":[{"$field":"$sm#id"},{"$strVal":"model:B"}]},{"$eq":[{"$field":"$sm#id"},{"$strVal":"model:C"}]},{"$eq":[{"$field":"$sm#id"},{"$strVal":"model:D"}]}]}`
	const visible = `{"$eq":[{"$strVal":"Visible"},{"$field":"$sm#idShort"}]}`
	const hidden = `{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Hidden"}]}`
	and := func(a, b string) string { return `{"$select":"id","$condition":{"$and":[` + a + "," + b + "]}}" }
	for _, tc := range []struct {
		policySubject, query string
		want                 []string
	}{
		{"all", and(ids, visible), []string{"model:D"}},
		{"all", and(hidden, ids), []string{"model:B"}},
		{"scoped", and(ids, hidden), []string{}},
		{"all", and(visible, `{"$eq":[{"$strVal":"model:C"},{"$field":"$sm#id"}]}`), []string{}},
	} {
		reference := postIdentifierPage(ctx, legacy, tc.policySubject, tc.query, "")
		candidate := postIdentifierPage(ctx, guarded, tc.policySubject, tc.query, "")
		checkIdentifierPage(t, reference, tc.want, "")
		checkIdentifierPage(t, candidate, tc.want, "")
		require.JSONEq(t, reference.Body.String(), candidate.Body.String())
	}
	for _, router := range []http.Handler{legacy, guarded} {
		readable := postIdentifierPage(ctx, router, "all", and(visible, ids), "model:B")
		checkIdentifierPage(t, readable, []string{"model:D"}, "")
		external := postIdentifierPage(ctx, router, "all", identifierQuery(t, "model:D", "model:E"), "model:C")
		checkIdentifierPage(t, external, []string{"model:D", "model:E"}, "")
	}
	hiddenCursor := postIdentifierPage(ctx, guarded, "scoped", and(visible, ids), "model:B")
	absent := postIdentifierPage(ctx, guarded, "scoped", and(visible, ids), "model:Missing")
	checkIdentifierPage(t, hiddenCursor, []string{}, "")
	require.JSONEq(t, hiddenCursor.Body.String(), absent.Body.String())
	unbounded := postIdentifierPage(ctx, guarded, "all", and(visible, hidden), "")
	require.Equal(t, http.StatusServiceUnavailable, unbounded.Code, unbounded.Body.String())
}

func TestPublishedSubjectSelectorPreservesAlternativesAndNegation(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, reference, protected := guardedReadFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	query := identifierQuery(t, "model:A", "model:B")
	const subject = `{"$eq":[{"$strVal":"reader"},{"$attribute":{"CLAIM":"sub"}}]}`
	const visible = `{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"Visible"}]}`
	const rule = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"OBJECTS":[{"ROUTE":"/query/submodels"}],"FORMULA":`
	for _, tc := range []struct {
		name, formula, selector string
		wantReader, wantGuest   []string
	}{
		{"conjunction", `{"$and":[` + visible + `,{"$and":[` + subject + `,{"$boolean":true}]}]}`, "reader", []string{"model:A"}, nil},
		{"disjunction", `{"$or":[` + subject + `,` + visible + `]}`, "", []string{"model:A", "model:B"}, []string{"model:A"}},
		{"negation", `{"$not":` + subject + `}`, "", nil, []string{"model:A", "model:B"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(rule+tc.formula+`} ]}}`), tc.name)
			require.NoError(t, err)
			var subject sql.NullString
			latest := dialect.From("basyx_enforcement.compiled_rule").Select("subject").Order(goqu.C("version_id").Desc()).Limit(1)
			require.NoError(t, readRow(t, f.db, latest, &subject))
			require.Equal(t, sql.NullString{String: tc.selector, Valid: tc.selector != ""}, subject)
			for _, actor := range []struct {
				name string
				want []string
			}{{"reader", tc.wantReader}, {"guest", tc.wantGuest}} {
				normal := postIdentifierPage(ctx, reference, actor.name, query, "")
				guarded := postIdentifierPage(ctx, protected, actor.name, query, "")
				require.Equal(t, normal.Code, guarded.Code, guarded.Body.String())
				if actor.want == nil {
					require.Equal(t, http.StatusForbidden, guarded.Code)
					continue
				}
				require.JSONEq(t, normal.Body.String(), guarded.Body.String())
				checkIdentifierPage(t, guarded, actor.want, "")
			}
		})
	}
}
