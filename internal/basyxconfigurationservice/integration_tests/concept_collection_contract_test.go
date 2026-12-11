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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func conceptCollectionRules() []map[string]any {
	twins := elementReadTestRule("collectionTwins", conceptCollection)
	twins["FORMULA"] = map[string]any{"$and": []any{twins["FORMULA"], queryFieldEquals("$cd#idShort", "Twin")}}
	notTwins := elementReadTestRule("collectionOthers", conceptCollection)
	notTwins["FORMULA"] = map[string]any{"$and": []any{notTwins["FORMULA"], map[string]any{"$not": queryFieldEquals("$cd#idShort", "Twin")}}}
	return []map[string]any{elementReadTestRule("collectionReader", conceptCollection), elementReadTestRule("collectionMasked", conceptCollection, "$cd#idShort"), twins, notTwins}
}

func assertConceptPageIDs(t *testing.T, client environmentReadClient, actor, query string, want []string, next string, showShort bool) {
	t.Helper()
	got := client.request(t, actor, http.MethodGet, conceptCollection+"?"+query, nil, "")
	require.Equal(t, 200, got.Status, string(got.Body))
	var page struct {
		Result   []map[string]any  `json:"result"`
		Metadata map[string]string `json:"paging_metadata"`
	}
	require.NoError(t, json.Unmarshal(got.Body, &page))
	require.NotNil(t, page.Result)
	gotIDs := make([]string, 0, len(page.Result))
	for _, doc := range page.Result {
		gotIDs = append(gotIDs, doc["id"].(string))
		_, ok := doc["idShort"]
		require.Equal(t, showShort, ok)
		require.Equal(t, "ConceptDescription", doc["modelType"])
		if doc["id"] == conceptQueryIDs[2] {
			require.Equal(t, conceptPointReferencesAsJSON(t), doc["isCaseOf"])
		}
	}
	require.Equal(t, append([]string{}, want...), gotIDs)
	if next == "" {
		require.Empty(t, page.Metadata)
	} else {
		require.Equal(t, map[string]string{"cursor": common.EncodeString(next)}, page.Metadata)
	}
}

func conceptPointReferencesAsJSON(t *testing.T) []any {
	t.Helper()
	raw, err := json.Marshal(conceptPointReferences())
	require.NoError(t, err)
	var list []any
	require.NoError(t, json.Unmarshal(raw, &list))
	return list
}

func verifyConceptCollection(t *testing.T, c environmentReadClient) {
	t.Helper()
	ids := conceptQueryIDs
	caseRef, err := json.Marshal(conceptPointReferences()[0])
	require.NoError(t, err)
	specRef, err := json.Marshal(conceptPointReferences()[0])
	require.NoError(t, err)
	withoutParent := conceptPointReferences()[1].(map[string]any)
	shorter, err := json.Marshal(map[string]any{"keys": withoutParent["keys"], "type": withoutParent["type"]})
	require.NoError(t, err)
	for _, tc := range []struct {
		actor, query string
		ids          []string
		next         string
		short        bool
	}{
		{"collectionReader", "limit=2", ids[:2], ids[2], true},
		{"collectionReader", "limit=1&cursor=" + common.EncodeString("  "+ids[2]+"  "), ids[2:3], ids[3], true},
		{"collectionReader", "cursor=" + common.EncodeString(ids[2]) + "&idShort=Twin", ids[3:], "", true},
		{"collectionReader", "idShort=" + url.QueryEscape(" Twin "), nil, "", true},
		{"collectionOthers", "", []string{ids[0], ids[2]}, "", true},
		{"collectionTwins", "", []string{ids[1], ids[3]}, "", true},
		{"collectionTwins", "cursor=" + common.EncodeString(ids[2]), nil, "", true},
		{"collectionTwins", "cursor=" + common.EncodeString("urn:concept:absent"), nil, "", true},
		{"collectionMasked", "limit=2", ids[:2], ids[2], false},
		{"collectionMasked", "idShort=Twin", nil, "", false},
		{"collectionReader", "isCaseOf=" + common.EncodeString(string(shorter)), nil, "", true},
		{"collectionReader", "isCaseOf=" + common.EncodeString(string(caseRef)), ids[2:3], "", true},
		{"collectionReader", "dataSpecificationRef=" + common.EncodeString(string(specRef)), ids[3:], "", true},
		{"collectionReader", "isCaseOf=" + common.EncodeString(string(caseRef)) + "&dataSpecificationRef=" + common.EncodeString(string(specRef)), nil, "", true},
		{"collectionReader", "updatedFrom=2021-06-01T10:00:00.000000999Z", ids[3:], "", true},
		{"collectionReader", "updatedFrom=2021-06-01T10:00:00.000001Z", nil, "", true},
		{"collectionReader", "createdFrom=2030-01-01T00:00:00Z&updatedFrom=2021-06-01T10:00:00Z", ids[3:], "", true},
	} {
		assertConceptPageIDs(t, c, tc.actor, tc.query, tc.ids, tc.next, tc.short)
	}
	for _, query := range []string{"isCaseOf=***", "dataSpecificationRef=***", "limit=-1", "cursor=***"} {
		result := c.request(t, "collectionReader", http.MethodGet, conceptCollection+"?"+query, nil, "")
		require.Equal(t, http.StatusBadRequest, result.Status, string(result.Body))
	}
}

func verifyConceptPageEnvelope(t *testing.T, f *scopeFixture, signingKey string) {
	t.Helper()
	key, err := hex.DecodeString(signingKey)
	require.NoError(t, err)
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.read_concept_page")).Select("document", "case_references", "next_cursor").ToSQL()
	require.NoError(t, err)
	for _, tc := range []struct {
		method, path, actor string
		accepted            bool
	}{
		{"GET", conceptCollection, "collectionMasked", true}, {"GET", conceptCollection + "/*", "collectionReader", false},
		{"POST", conceptCollection, "collectionReader", false}, {"GET", "/query/concept-descriptions", "collectionReader", false},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": tc.method, "path": tc.path, "identifier": "", "elementPath": "", "conceptPage": map[string]string{}, "limit": 1, "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}})
			rows, err := tx.QueryContext(t.Context(), q, args...)
			if !tc.accepted {
				if err == nil {
					for rows.Next() {
					}
					err = rows.Err()
					_ = rows.Close()
				}
				require.True(t, common.IsPostgresErrorCode(err, "42501"), "%v", err)
				return
			}
			require.NoError(t, err)
			defer func() { _ = rows.Close() }()
			var header, references []byte
			var cursor sql.NullString
			require.True(t, rows.Next())
			require.NoError(t, rows.Scan(&header, &references, &cursor))
			require.NotContains(t, string(header), "idShort")
			require.Empty(t, references)
			require.False(t, cursor.Valid)
			require.True(t, rows.Next())
			require.NoError(t, rows.Scan(&header, &references, &cursor))
			require.Empty(t, header)
			require.Empty(t, references)
			require.Equal(t, conceptQueryIDs[1], cursor.String)
			require.False(t, rows.Next())
			require.NoError(t, rows.Err())
		})
	}
}

func verifyConceptPageLookahead(t *testing.T, f *scopeFixture, c environmentReadClient) {
	t.Helper()
	const id = "urn:concept:Z"
	q, args, err := dialect.Insert("concept_description").Rows(goqu.Record{"id": id, "data": `{"modelType":"ConceptDescription","id":"urn:concept:Z","unexpectedMember":"outside qualified shape"}`}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	assertConceptPageIDs(t, c, "collectionReader", "limit=1&cursor="+common.EncodeString(conceptQueryIDs[3]), conceptQueryIDs[3:], id, true)
	failed := c.request(t, "collectionReader", http.MethodGet, conceptCollection+"?cursor="+common.EncodeString(id), nil, "")
	require.Equal(t, http.StatusServiceUnavailable, failed.Status, string(failed.Body))
	require.NotContains(t, string(failed.Body), "outside qualified shape")
}

func verifyConceptReferenceSelectorPagination(t *testing.T, f *scopeFixture, c environmentReadClient) {
	t.Helper()
	ref := map[string]any{"type": "ExternalReference", "keys": []map[string]string{{"type": "GlobalReference", "value": "urn:indexed:selector"}}}
	ids := []string{"urn:indexed:1", "urn:indexed:2", "urn:indexed:3"}
	for i, id := range ids {
		refs := []any{ref}
		if i == 1 {
			refs = append(refs, conceptPointReferences()[0])
		}
		body, err := json.Marshal(map[string]any{"id": id, "idShort": "Selector", "modelType": "ConceptDescription", "isCaseOf": refs})
		require.NoError(t, err)
		q, args, err := dialect.Insert("concept_description").Rows(goqu.Record{"id": id, "id_short": "Selector", "data": string(body)}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	raw, err := json.Marshal(ref)
	require.NoError(t, err)
	selector := "isCaseOf=" + common.EncodeString(string(raw))
	assertConceptPageIDs(t, c, "collectionReader", "limit=1&"+selector, ids[:1], ids[1], true)
	assertConceptPageIDs(t, c, "collectionReader", "limit=1&cursor="+common.EncodeString(ids[1])+"&"+selector, ids[1:2], ids[2], true)
	assertConceptPageIDs(t, c, "collectionMasked", "limit=100&"+selector, ids, "", false)
}
