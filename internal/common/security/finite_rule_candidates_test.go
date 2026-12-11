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
// Author: Martin Stemmer ( Fraunhofer IESE )

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const finiteTestRoute = "/query/shells"

func candidateDocument(tb testing.TB, formulas []string) []byte {
	tb.Helper()
	var rules []json.RawMessage
	for i, f := range formulas {
		mask := ""
		if i%3 == 0 {
			mask = `,"FILTER":{"FRAGMENT":"$aas#idShort","CONDITION":{"$boolean":false}}`
		}
		raw := `{"ACL":{"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"OBJECTS":[{"ROUTE":"/query/shells"}],"FORMULA":` + f + mask + `}`
		rules = append(rules, json.RawMessage(raw))
	}
	data, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(tb, err)
	return data
}

func parseFiniteTestModel(tb testing.TB, formulas []string) *AccessModel {
	tb.Helper()
	router := chi.NewRouter()
	router.MethodFunc(http.MethodPost, finiteTestRoute, func(http.ResponseWriter, *http.Request) {})
	model, err := ParseAccessModel(candidateDocument(tb, formulas), router, "")
	require.NoError(tb, err)
	return model.WithPolicyID("finite-test-revision")
}

func subjectEquality(subject string, reversed bool) string {
	a := `{"$attribute":{"CLAIM":"sub"}}`
	b := fmt.Sprintf(`{"$strVal":%q}`, subject)
	if reversed {
		a, b = b, a
	}
	return `{"$eq":[` + a + "," + b + `]}`
}

func TestFiniteCandidatesKeepDecisionFilterAndRuleAttribution(t *testing.T) {
	a, b := subjectEquality("a", false), subjectEquality("b", true)
	field := `{"$eq":[{"$field":"$aas#idShort"},{"$strVal":"One"}]}`
	model := parseFiniteTestModel(t, []string{b, field, a, `{"$and":[` + b + `,` + field + `]}`, `{"$or":[` + a + `,` + b + `]}`, `{"$not":` + b + `}`, subjectEquality("01", false), a})
	for _, claims := range []Claims{{"sub": "a"}, {"sub": "b"}, {"sub": "01"}, {"sub": "1"}, {"sub": ""}, {}, {"sub": 1}, {"sub": []any{"a"}}, {"sub": true}, {"sub": nil}} {
		for _, implicit := range []bool{false, true} {
			in := EvalInput{Method: "POST", Path: finiteTestRoute, Claims: claims}
			opts := grammar.SimplifyOptions{EnableImplicitCasts: implicit}
			want := model.AuthorizeWithFilterWithOptions(in, opts)
			in.indexIdentifierRules = true
			got := model.AuthorizeWithFilterWithOptions(in, opts)
			require.Equal(t, want, got, "claims=%v implicit=%t", claims, implicit)
			require.Equal(t, "finite-test-revision", got.PolicyID)
			if sub, ok := claims["sub"].(string); ok && sub == "a" {
				require.Contains(t, got.MatchedRuleID, model.rules[2].id)
				require.NotContains(t, got.MatchedRuleID, model.rules[0].id)
			}
		}
	}
}

func TestFiniteIdentifierAdmissionOnlyForInstalledOperations(t *testing.T) {
	var routes FiniteIdentifierRoutes
	routes.RegisterIdentifierAdmission(finiteTestRoute)
	routes.RegisterIdentifierAdmission("/shells/$reference")
	for _, tc := range []struct {
		method, path, policy string
		want                 bool
	}{
		{"POST", "/api/query/shells", "/api/query/shells", true}, {"GET", "/api/query/shells", "/api/query/shells", false},
		{"POST", "/api/query/submodels", "/api/query/submodels", false}, {"POST", "/query/shells", "/query/shells", false},
		{"POST", "/api/query/%73hells", "/api/query/shells", false}, {"POST", "/api/shells/$reference", "/api/shells/$reference", false},
	} {
		require.Equal(t, tc.want, indexedIdentifierRequest(routes.HasIdentifierAdmission, tc.method, "/api", tc.policy, tc.path))
	}
}

func TestFiniteIdentifierAdmissionPrecedesRequestParsing(t *testing.T) {
	var routes FiniteIdentifierRoutes
	routes.RegisterIdentifierAdmission(finiteTestRoute)
	model := parseFiniteTestModel(t, []string{subjectEquality("reader", false)})
	for _, claims := range []Claims{nil, {}, {"sub": "ungranted"}, {"sub": "reader"}} {
		var beforeDecision, afterDecision AuthorizationDecision
		run := func(indexed bool, decision *AuthorizationDecision) (int, string) {
			cfg := ABACSettings{Enabled: true, Model: model}
			if indexed {
				cfg.finiteIdentifierAdmission = routes.HasIdentifierAdmission
			}
			h := ABACMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*decision, _ = AuthorizationDecisionFromContext(r.Context())
				http.Error(w, "invalid query", http.StatusBadRequest)
			}))
			req := httptest.NewRequest(http.MethodPost, finiteTestRoute, strings.NewReader("{"))
			if claims != nil {
				req = req.WithContext(context.WithValue(req.Context(), ClaimsKey, claims))
			}
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			return res.Code, res.Body.String()
		}
		before, body := run(false, &beforeDecision)
		after, actual := run(true, &afterDecision)
		require.Equal(t, before, after)
		require.Equal(t, beforeDecision, afterDecision)
		switch {
		case claims == nil:
			require.Equal(t, 401, after)
		case claims["sub"] == "reader":
			require.Equal(t, 400, after)
			require.Equal(t, body, actual)
			require.NotEmpty(t, afterDecision.MatchedRuleID)
		default:
			require.Equal(t, 403, after)
		}
	}
}

func BenchmarkFiniteIdentifierAdmission(b *testing.B) {
	for _, n := range []int{1, 1000} {
		forms := make([]string, n)
		for i := range forms {
			forms[i] = subjectEquality(fmt.Sprint(i), false)
		}
		model := parseFiniteTestModel(b, forms)
		b.Run(fmt.Sprintf("%d/build", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var idx finiteRuleIndex
				idx.build(model.rules)
				if len(idx.subjects) != n {
					b.Fatal("unexpected candidate count")
				}
			}
		})
		for _, indexed := range []bool{false, true} {
			name := fmt.Sprintf("%d/index-%t", n, indexed)
			in := EvalInput{Method: "POST", Path: finiteTestRoute, Claims: Claims{"sub": fmt.Sprint(n - 1)}, indexIdentifierRules: indexed}
			want := model.AuthorizeWithFilterWithOptions(in, grammar.DefaultSimplifyOptions())
			if !want.Allowed {
				b.Fatal("expected test actor to match")
			}
			b.Run(name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					got := model.AuthorizeWithFilterWithOptions(in, grammar.DefaultSimplifyOptions())
					if got.MatchedRuleID != want.MatchedRuleID {
						b.Fatal("rule order changed")
					}
				}
			})
		}
	}
}

func TestIndependentFinitePolicyRevisionsAreSafeOnFirstConcurrentRead(t *testing.T) {
	models := []*AccessModel{
		parseFiniteTestModel(t, []string{subjectEquality("a", false), subjectEquality("b", false)}),
		parseFiniteTestModel(t, []string{subjectEquality("b", true), subjectEquality("c", true)}),
	}
	opts := grammar.DefaultSimplifyOptions()
	var clients sync.WaitGroup
	for i := range 32 {
		m := models[i%len(models)]
		sub := []string{"a", "b", "c", "d"}[i%4]
		in := EvalInput{Method: "POST", Path: finiteTestRoute, Claims: Claims{"sub": sub}}
		want := m.AuthorizeWithFilterWithOptions(in, opts)
		in.indexIdentifierRules = true
		clients.Go(func() {
			got := m.AuthorizeWithFilterWithOptions(in, opts)
			if got.Allowed != want.Allowed || got.MatchedRuleID != want.MatchedRuleID {
				t.Errorf("caller %s got %v/%q, want %v/%q", sub, got.Allowed, got.MatchedRuleID, want.Allowed, want.MatchedRuleID)
			}
		})
	}
	clients.Wait()
}

func BenchmarkFiniteIdentifierRuleDistributions(b *testing.B) {
	const count = 1000
	for _, kind := range []string{"wildcard", "half-wildcard", "one-subject"} {
		forms := make([]string, count)
		for i := range forms {
			switch {
			case kind == "wildcard" || (kind == "half-wildcard" && i%2 == 0):
				forms[i] = `{"$boolean":true}`
			case kind == "one-subject":
				forms[i] = subjectEquality("reader", false)
			default:
				forms[i] = subjectEquality(fmt.Sprint(i), false)
			}
		}
		model := parseFiniteTestModel(b, forms)
		for _, indexed := range []bool{false, true} {
			in := EvalInput{Method: "POST", Path: finiteTestRoute, Claims: Claims{"sub": "reader"}, indexIdentifierRules: indexed}
			want := model.AuthorizeWithFilterWithOptions(in, grammar.DefaultSimplifyOptions())
			b.Run(fmt.Sprintf("%s/index-%t", kind, indexed), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					got := model.AuthorizeWithFilterWithOptions(in, grammar.DefaultSimplifyOptions())
					if got.MatchedRuleID != want.MatchedRuleID {
						b.Fatal("rule order changed")
					}
				}
			})
		}
	}
}
