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
	"fmt"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

type fullPageResult struct {
	Result   []map[string]any `json:"result"`
	Metadata map[string]any   `json:"paging_metadata"`
}

func fetchFullPage(t *testing.T, client environmentReadClient, actor, query string) fullPageResult {
	t.Helper()
	return fetchCollectionPage(t, client, actor, "/submodels?idShort=FullPage&limit=1"+query)
}

func verifyFullPagePair(t *testing.T, f *scopeFixture, issuer string, first, second environmentReadClient) {
	t.Helper()
	const prefix = "urn:full:page:"
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(prefix+"02")), &uid))
	g := grant(rebac.ResourceKey("submodel", uid))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "viewer", rebac.UserKey(issuer, "fullViewer"), issuer, "fullViewer"
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	verifyPointSubmodelScope(t, first, prefix+"02", false)
	require.Empty(t, fetchMetadataPage(t, first, "fullViewer", "?idShort=FullPage").Result)
	require.Empty(t, fetchCollectionPage(t, first, "fullViewer", valuePageRoute+"?idShort=FullPage").Result)
	require.Empty(t, fetchFullPage(t, first, "fullViewer", "").Result)
	require.True(t, insertGrant(t, alpha, g))
	for _, client := range []environmentReadClient{first, second} {
		verifyFullPageTree(t, client, false)
		verifyFullPageTree(t, client, true)
		metadata := fetchMetadataPage(t, client, "fullViewer", "?idShort=FullPage")
		require.Len(t, metadata.Result, 1)
		require.Equal(t, prefix+"02", metadata.Result[0]["id"])
		require.Empty(t, metadata.Metadata)
		require.Equal(t, []map[string]any{{}}, fetchCollectionPage(t, client, "fullViewer", valuePageRoute+"?idShort=FullPage").Result)
		verifyFullPageSelectors(t, client)
		verifyMixedFullPage(t, client)
		verifyOrderedListPage(t, client)
		verifyPointSubmodelRead(t, client)
		selected := fetchFullPage(t, client, "fullSelected", "")
		require.Len(t, selected.Result, 1)
		require.Equal(t, "urn:full:page:01", selected.Result[0]["id"])
		require.Empty(t, selected.Metadata)
		page := fetchFullPage(t, client, "fullReader", "&cursor="+common.EncodeString(prefix+"02"))
		require.Len(t, page.Result, 1)
		require.Equal(t, prefix+"02", page.Result[0]["id"])
		require.NotContains(t, page.Result[0], "submodelElements")
		require.Equal(t, map[string]any{"cursor": common.EncodeString(prefix + "03")}, page.Metadata)
		verifyPointSubmodelScope(t, client, prefix+"02", true)
		allowed := fetchFullPage(t, client, "fullViewer", "")
		require.Len(t, allowed.Result, 1)
		require.Equal(t, prefix+"02", allowed.Result[0]["id"])
		require.Empty(t, allowed.Metadata)
		hidden := fetchFullPage(t, client, "fullViewer", "&cursor="+common.EncodeString(prefix+"01"))
		absent := fetchFullPage(t, client, "fullViewer", "&cursor="+common.EncodeString(prefix+"absent"))
		require.Equal(t, absent, hidden)
		require.Empty(t, hidden.Result)
		require.Empty(t, hidden.Metadata)
	}
	removeTestGrant(t, alpha, g)
	verifyPointSubmodelScope(t, second, prefix+"02", false)
	require.Empty(t, fetchMetadataPage(t, second, "fullViewer", "?idShort=FullPage").Result)
	require.Empty(t, fetchCollectionPage(t, second, "fullViewer", valuePageRoute+"?idShort=FullPage").Result)
	require.Empty(t, fetchFullPage(t, second, "fullViewer", "").Result)
}

func verifyFullPageSelectors(t *testing.T, client environmentReadClient) {
	t.Helper()
	const cutoff = "2024-06-01T12:00:00.123456Z"
	const updated = "&updatedFrom=" + cutoff
	for _, entry := range []struct{ query, first, next string }{
		{"&createdFrom=" + cutoff, "02", ""},
		{updated, "03", ""},
		{"&createdFrom=2024-06-01T14%3A00%3A00.123456%2B02%3A00" + updated, "02", "03"},
		{"&createdFrom=2024-06-01T12:00:00.123457Z" + updated, "03", ""},
	} {
		page := fetchFullPage(t, client, "fullReader", entry.query)
		require.Len(t, page.Result, 1)
		require.Equal(t, "urn:full:page:"+entry.first, page.Result[0]["id"])
		if entry.next == "" {
			require.Empty(t, page.Metadata)
		} else {
			require.Equal(t, common.EncodeString("urn:full:page:"+entry.next), page.Metadata["cursor"])
		}
	}
	masked := fetchFullPage(t, client, "fullNameMasked", "")
	require.Empty(t, masked.Result)
	require.Empty(t, masked.Metadata)
}

func verifyOrderedListPage(t *testing.T, client environmentReadClient) {
	t.Helper()
	const selector = "?idShort=OrderedLists"
	full := fetchCollectionPage(t, client, "fullReader", "/submodels"+selector)
	require.Len(t, full.Result, 1)
	lists := full.Result[0]["submodelElements"].([]any)
	require.Len(t, lists, 2)
	require.NotContains(t, lists[0], "value")
	members := lists[1].(map[string]any)["value"].([]any)
	require.Len(t, members, 12)
	values := make([]any, len(members))
	for i, m := range members {
		p := m.(map[string]any)
		require.NotContains(t, p, "idShort")
		if i == 3 {
			require.NotContains(t, p, "value")
			continue
		}
		require.Equal(t, fmt.Sprint(i), p["value"])
		values[i] = float64(i)
	}
	masked := fetchCollectionPage(t, client, "fullMasked", "/submodels"+selector)
	for _, list := range masked.Result[0]["submodelElements"].([]any) {
		require.NotContains(t, list, "value")
		require.Equal(t, "Property", list.(map[string]any)["typeValueListElement"])
	}
	require.Equal(t, []map[string]any{{"Items": values}}, fetchCollectionPage(t, client, "values", valuePageRoute+selector).Result)
	require.Equal(t, []map[string]any{{}}, fetchCollectionPage(t, client, "valuesMasked", valuePageRoute+selector).Result)
	require.Equal(t, []map[string]any{{"Empty": []any{}, "Items": []any{}}}, fetchCollectionPage(t, client, "valuesMasked", valuePageRoute+selector+"&level=core").Result)
}

func verifyMixedFullPage(t *testing.T, client environmentReadClient) {
	t.Helper()
	for _, entry := range []struct{ actor, extent, blob, file string }{
		{"fullReader", "withoutBlobValue", "", "/files/readme.txt"},
		{"fullReader", "withBlobValue", "AQID", "/files/readme.txt"},
		{"fullMasked", "withBlobValue", "", ""},
	} {
		res := client.request(t, entry.actor, http.MethodGet, "/submodels?idShort=FullMixed&extent="+entry.extent, nil, "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		var page fullPageResult
		require.NoError(t, json.Unmarshal(res.Body, &page))
		require.Len(t, page.Result, 1)
		blob := map[string]any{"modelType": "Blob", "idShort": "Blob", "contentType": "application/octet-stream"}
		if entry.blob != "" {
			blob["value"] = entry.blob
		}
		file := map[string]any{"modelType": "File", "idShort": "File", "contentType": "text/plain"}
		if entry.file != "" {
			file["value"] = entry.file
		}
		definition := map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": "urn:fixture:temperature"}}}
		languages := map[string]any{"modelType": "MultiLanguageProperty", "idShort": "Languages", "valueId": definition}
		target := map[string]any{"modelType": "ReferenceElement", "idShort": "Reference"}
		if entry.actor == "fullReader" {
			languages["value"] = []any{map[string]any{"language": "en", "text": "Temperature"}, map[string]any{"language": "de", "text": "Wärme"}}
			target["value"] = definition
		}
		require.Equal(t, []any{blob, file, languages,
			map[string]any{"modelType": "MultiLanguageProperty", "idShort": "LanguagesEmpty"},
			map[string]any{"modelType": "Range", "idShort": "Range", "valueType": "xs:int", "min": "1", "max": "7"},
			map[string]any{"modelType": "Range", "idShort": "RangeMax", "valueType": "xs:int", "max": "0"},
			map[string]any{"modelType": "Range", "idShort": "RangeMin", "valueType": "xs:int", "min": "0"},
			target, map[string]any{"modelType": "ReferenceElement", "idShort": "ReferenceEmpty"},
			map[string]any{"modelType": "Capability", "idShort": "Skill"},
		}, page.Result[0]["submodelElements"])
	}
}

func verifyFullPageLeafReferences(t *testing.T, f *scopeFixture, signingKey string) {
	t.Helper()
	key, err := hex.DecodeString(signingKey)
	require.NoError(t, err)
	verifyFullPageRequestBindings(t, f, key)
	masked := projectedFullPageReferences(t, f, key, "fullMasked")
	require.JSONEq(t, `{"Languages":{"value_id":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:fixture:temperature"}]},"value":null},"Reference":{"value":null}}`, masked)
	visible := projectedFullPageReferences(t, f, key, "fullReader")
	require.NotContains(t, visible, "urn:fixture:unused-tail")
	require.Contains(t, visible, "urn:fixture:temperature")
	require.Contains(t, visible, "Wärme")
}

func projectedFullPageReferences(t *testing.T, f *scopeFixture, key []byte, actor string) string {
	t.Helper()
	tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	body, signature := signReadTestEnvelope(t, tx, key, map[string]any{
		"scope": "alpha", "method": "GET", "path": "/submodels", "identifier": "", "elementPath": "",
		"fullPage": map[string]string{"idShort": "FullMixed"}, "limit": 1, "claims": map[string]string{"sub": actor}, "subjectKeys": []string{},
	})
	q := dialect.From(goqu.Func("basyx_enforcement.read_submodel_page", body, signature)).
		Select(goqu.Func("jsonb_object_agg", goqu.C("id_short"), goqu.C("element_payload"))).
		Where(goqu.C("id_short").In("Languages", "Reference"))
	var raw []byte
	recorderSQL(t, tx, q, &raw)
	return string(raw)
}

func verifyFullPageRequestBindings(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	for _, c := range []struct{ scope, method, path string }{
		{"alpha", "GET", "/submodels/$metadata"}, {"alpha", "GET", submodelReferencesRoute},
		{"alpha", "GET", pathListRoute}, {"alpha", "GET", valuePageRoute},
		{"alpha", "POST", "/submodels"}, {"beta", "GET", "/submodels"},
	} {
		t.Run(c.scope+c.method+c.path+"/full_page", func(t *testing.T) {
			tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			body, signature := signReadTestEnvelope(t, tx, key, map[string]any{
				"scope": c.scope, "method": c.method, "path": c.path, "identifier": "", "elementPath": "", "fullPage": map[string]string{}, "limit": 1,
				"claims": map[string]string{"sub": "fullReader"}, "subjectKeys": []string{},
			})
			q, args, err := dialect.From(goqu.Func("basyx_enforcement.read_submodel_page", body, signature)).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
			require.NoError(t, err)
			var count int
			err = tx.QueryRowContext(t.Context(), q, args...).Scan(&count)
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "unexpected signed scope, verb or representation: %v", err)
		})
	}
}

func verifyFullPageTree(t *testing.T, client environmentReadClient, masked bool) {
	t.Helper()
	actor := "fullReader"
	if masked {
		actor = "fullMasked"
	}
	page := fetchFullPage(t, client, actor, "")
	require.Len(t, page.Result, 1)
	require.Equal(t, "urn:full:page:01", page.Result[0]["id"])
	require.Equal(t, "FullPage", page.Result[0]["idShort"])
	require.Equal(t, map[string]any{"cursor": common.EncodeString("urn:full:page:02")}, page.Metadata)
	items, ok := page.Result[0]["submodelElements"].([]any)
	require.True(t, ok)
	require.Len(t, items, 100)
	group := items[0].(map[string]any)
	require.Equal(t, "Group", group["idShort"])
	if masked {
		require.NotContains(t, group, "value")
	} else {
		require.Equal(t, []any{map[string]any{"modelType": "Property", "idShort": "Child", "valueType": "xs:string", "value": "nested"}}, group["value"])
	}
	for i, raw := range items[1:] {
		p := raw.(map[string]any)
		require.Equal(t, fmt.Sprintf("P%03d", i+1), p["idShort"])
		if masked {
			require.NotContains(t, p, "value")
		} else {
			require.Equal(t, "visible", p["value"])
		}
	}
}
