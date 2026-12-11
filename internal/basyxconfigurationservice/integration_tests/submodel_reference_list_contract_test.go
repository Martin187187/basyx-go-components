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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const submodelReferencesRoute = "/submodels/$reference"

var submodelReferenceIDs = []string{"urn:reference-page:A", "urn:reference-page:B", "urn:reference-page:C", "urn:reference-page:D"}

func singlePageReference(value string) map[string]any {
	return map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": value}}}
}

func nestedPageReference(referred bool) map[string]any {
	r := map[string]any{"type": "ModelReference", "keys": []any{map[string]any{"type": "Submodel", "value": "urn:reference-page:schema"}, map[string]any{"type": "Property", "value": "Reading"}}}
	if referred {
		r["referredSemanticId"] = singlePageReference("urn:reference-page:parent")
	}
	return r
}

func seedSubmodelReferenceList(t *testing.T, f *scopeFixture) {
	t.Helper()
	shared := singlePageReference("urn:reference-page:shared")
	for _, i := range []int{3, 0, 2, 1} {
		doc := map[string]any{"modelType": "Submodel", "id": submodelReferenceIDs[i], "idShort": "ReferenceSingle"}
		switch i {
		case 0:
			doc["semanticId"] = shared
		case 1:
			doc["idShort"] = "ReferenceTwin"
			doc["semanticId"] = singlePageReference("urn:reference-page:other")
			doc["supplementalSemanticIds"] = []any{shared}
		case 2:
			doc["semanticId"] = nestedPageReference(true)
		case 3:
			doc["idShort"] = "ReferenceTwin"
			doc["semanticId"] = nestedPageReference(false)
		}
		model, err := jsonization.SubmodelFromJsonable(doc)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
}

func submodelReferencePageRules() []map[string]any {
	var rules []map[string]any
	for _, policy := range []struct {
		actor string
		masks []string
	}{
		{"referencePage", nil}, {"refHiddenName", []string{"$sm#idShort"}},
		{"refHiddenPrimary", []string{"$sm#semanticId"}}, {"refHiddenSupplement", []string{"$sm#supplementalSemanticIds[]"}},
		{"refHiddenFirst", []string{"$sm#semanticId.keys[0]"}}, {"refHiddenKeys", []string{"$sm#semanticId.keys[]"}},
		{"refHiddenSupplementKeys", []string{"$sm#supplementalSemanticIds[].keys[]"}},
		{"refOverlap", []string{"$sm#semanticId"}}, {"refOverlap", nil},
		{"refPartial", []string{"$sm#semanticId.keys[0]"}}, {"refPartial", []string{"$sm#semanticId.keys[1]"}},
		{"refSplit", []string{"$sm#idShort"}}, {"refSplit", []string{"$sm#semanticId", "$sm#supplementalSemanticIds[]"}},
	} {
		for _, id := range submodelReferenceIDs {
			rule := elementReadTestRule(policy.actor, submodelReferencesRoute, policy.masks...)
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#id", id)}}
			rules = append(rules, rule)
		}
	}
	limited := elementReadTestRule("refNamed", submodelReferencesRoute)
	limited["FORMULA"] = map[string]any{"$and": []any{limited["FORMULA"], queryFieldEquals("$sm#idShort", "ReferenceTwin")}}
	return append(rules, limited)
}

func encodedReferenceParameter(t *testing.T, document map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	return common.EncodeString(string(raw))
}

func referencePageURL(values url.Values) string {
	return submodelReferencesRoute + "?limit=2&" + values.Encode()
}

func assertSubmodelRefPage(t *testing.T, client environmentReadClient, actor string, values url.Values, ids []string, next string) {
	t.Helper()
	result := client.request(t, actor, http.MethodGet, referencePageURL(values), nil, `"ignored-list-validator"`)
	require.Equal(t, http.StatusOK, result.Status, "%s %v: %s", actor, values, result.Body)
	require.Empty(t, result.Header.Get("ETag"))
	want := make([]any, 0, len(ids))
	for _, id := range ids {
		want = append(want, map[string]any{"type": "ModelReference", "keys": []map[string]string{{"type": "Submodel", "value": id}}})
	}
	metadata := map[string]string{}
	if next != "" {
		metadata["cursor"] = common.EncodeString(next)
	}
	raw, err := json.Marshal(map[string]any{"result": want, "paging_metadata": metadata})
	require.NoError(t, err)
	require.JSONEq(t, string(raw), string(result.Body))
}

func verifySubmodelRefPage(t *testing.T, client environmentReadClient) {
	t.Helper()
	ids := submodelReferenceIDs
	twins := []string{ids[1], ids[3]}
	semantic := func(value map[string]any) url.Values {
		return url.Values{"semanticId": {encodedReferenceParameter(t, value)}}
	}
	shared := semantic(singlePageReference("urn:reference-page:shared"))
	for _, c := range []struct {
		actor string
		query url.Values
		ids   []string
		next  string
	}{
		{"referencePage", nil, ids[:2], ids[2]}, {"referencePage", url.Values{"cursor": {common.EncodeString(ids[2])}}, ids[2:], ""},
		{"referencePage", url.Values{"cursor": {common.EncodeString(ids[2])}, "idShort": {"ReferenceTwin"}}, ids[3:], ""},
		{"referencePage", url.Values{"idShort": {"ReferenceTwin"}}, twins, ""}, {"refHiddenName", url.Values{"idShort": {"ReferenceTwin"}}, nil, ""},
		{"referencePage", shared, ids[:2], ""}, {"referencePage", semantic(nestedPageReference(true)), ids[2:3], ""}, {"referencePage", semantic(nestedPageReference(false)), ids[3:], ""},
		{"refHiddenPrimary", shared, ids[1:2], ""}, {"refHiddenSupplement", shared, ids[:1], ""}, {"refHiddenFirst", shared, ids[1:2], ""}, {"refOverlap", shared, ids[:2], ""},
		{"refHiddenKeys", shared, ids[1:2], ""}, {"refHiddenSupplementKeys", shared, ids[:1], ""},
		{"refPartial", semantic(nestedPageReference(true)), ids[2:3], ""},
		{"refSplit", url.Values{"idShort": {"ReferenceTwin"}, "semanticId": {encodedReferenceParameter(t, singlePageReference("urn:reference-page:shared"))}}, ids[1:2], ""},
		{"refNamed", nil, twins, ""}, {"refNamed", url.Values{"cursor": {common.EncodeString(ids[2])}}, nil, ""},
		{"refNamed", url.Values{"cursor": {common.EncodeString("urn:reference-page:absent")}}, nil, ""},
		{"referencePage", url.Values{"level": {"future-modifier"}}, ids[:2], ids[2]},
	} {
		assertSubmodelRefPage(t, client, c.actor, c.query, c.ids, c.next)
	}
	for _, value := range []map[string]any{singlePageReference("urn:reference-page:shared"), nestedPageReference(true)} {
		query := semantic(value)
		expected := ids[:2]
		if value["referredSemanticId"] != nil {
			expected = ids[2:3]
		}
		got := client.request(t, "fullReader", http.MethodGet, "/submodels?"+query.Encode(), nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		var page fullPageResult
		require.NoError(t, json.Unmarshal(got.Body, &page))
		var received []string
		for _, model := range page.Result {
			received = append(received, model["id"].(string))
		}
		require.Equal(t, expected, received)
		require.Empty(t, page.Metadata)
	}
}

func verifySubmodelRefScopes(t *testing.T, f *scopeFixture, issuer, signingKey string, first, second environmentReadClient) {
	t.Helper()
	ids := submodelReferenceIDs
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(ids[1])), &uid))
	g := grant(rebac.ResourceKey("submodel", uid))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "viewer", rebac.UserKey(issuer, "refScope"), issuer, "refScope"
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	assertSubmodelRefPage(t, first, "refScope", nil, nil, "")
	require.True(t, insertGrant(t, alpha, g))
	for _, client := range []environmentReadClient{first, second} {
		verifySubmodelRefPage(t, client)
		assertSubmodelRefPage(t, client, "refScope", nil, ids[1:2], "")
	}
	removeTestGrant(t, alpha, g)
	assertSubmodelRefPage(t, second, "refScope", nil, nil, "")
	key, err := hex.DecodeString(signingKey)
	require.NoError(t, err)
	verifyReferenceListSignatures(t.Context(), t, f, key)
}

func verifyReferenceListSignatures(ctx context.Context, t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	for _, tc := range []struct {
		path, function string
		permitted      bool
	}{
		{submodelReferencesRoute, "read_submodel_references", true},
		{pathListRoute, "read_submodel_page_headers", false},
		{pathListRoute, "read_submodel_value_page", false},
		{"/submodels/$value", "read_submodel_paths", false},
		{pathListRoute, "read_submodel_references", false},
		{pathListRoute, "read_submodel_page_elements", false},
		{submodelReferencesRoute, "read_submodel_paths", false},
		{"/submodels/$metadata", "read_submodel_paths", false},
		{"/submodels", "read_submodel_paths", false},
		{submodelReferencesRoute, "read_submodel_page_headers", false},
		{submodelReferencesRoute, "read_submodel_page_elements", false},
		{"/submodels", "read_submodel_references", false},
		{"/submodels/$metadata", "read_submodel_page_elements", false},
		{"/submodels/$metadata", "read_submodel_references", false},
		{valuePageRoute, "read_submodel_page_elements", false},
		{valuePageRoute, "read_submodel_page_headers", false},
		{valuePageRoute, "read_submodel_references", false},
		{"/submodels", "read_submodel_value_page", false},
		{"/submodels/$metadata", "read_submodel_value_page", false},
		{submodelReferencesRoute, "read_submodel_value_page", false},
	} {
		t.Run(tc.path+"/"+tc.function, func(t *testing.T) {
			tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			bindReadTestEnvelope(t, tx, key, map[string]any{
				"scope": "alpha", "method": "GET", "path": tc.path, "identifier": "", "elementPath": "",
				"fullPage": map[string]string{}, "limit": 2, "claims": map[string]string{"sub": "referencePage"}, "subjectKeys": []string{},
			})
			sqlText, args, err := dialect.From(goqu.Func("basyx_enforcement." + tc.function)).Select(goqu.COUNT("*")).ToSQL()
			require.NoError(t, err)
			var count int
			err = tx.QueryRowContext(ctx, sqlText, args...).Scan(&count)
			if tc.permitted {
				require.NoError(t, err)
				require.Equal(t, 3, count)
				return
			}
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", tc.function, err)
		})
	}
}
