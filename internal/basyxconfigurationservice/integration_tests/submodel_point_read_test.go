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
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/stretchr/testify/require"
)

func fetchPointSubmodel(t *testing.T, client environmentReadClient, actor, path string) map[string]any {
	t.Helper()
	res := client.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(res.Body, &doc))
	tag := res.Header.Get("ETag")
	require.NotEmpty(t, tag)
	cached := client.request(t, actor, http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Empty(t, cached.Body)
	return doc
}

func verifyPointSubmodelRead(t *testing.T, client environmentReadClient) {
	t.Helper()
	base := "/submodels/" + common.EncodeString("urn:full:page:01")
	full := fetchPointSubmodel(t, client, "reader", base)
	children := full["submodelElements"].([]any)
	require.Len(t, children, 104)
	require.Equal(t, "P103", children[103].(map[string]any)["idShort"])
	verifyFullElementTreePages(t, client, base+"/submodel-elements", children)
	verifyElementValueTreePages(t, client, base+"/submodel-elements/$value")
	deep := fetchPointSubmodel(t, client, "reader", base+"/$value")
	require.Len(t, deep, 104)
	require.Equal(t, map[string]any{"Child": "nested"}, deep["Group"])
	core := fetchPointSubmodel(t, client, "reader", base+"/$value?level=core")
	require.Equal(t, map[string]any{}, core["Group"])
	require.Empty(t, fetchPointSubmodel(t, client, "pointMask", base+"/$value"))
	mixed := "/submodels/" + common.EncodeString("urn:full:mixed") + "/$value?extent=withBlobValue"
	values := fetchPointSubmodel(t, client, "pointMask", mixed)
	require.Equal(t, map[string]any{"min": float64(1), "max": float64(7)}, values["Range"])
	require.Equal(t, map[string]any{"max": float64(0)}, values["RangeMax"])
	require.Equal(t, map[string]any{"contentType": "application/octet-stream"}, values["Blob"])
	require.NotContains(t, values, "Languages")
	missing := "/submodels/" + common.EncodeString("urn:full:absent")
	for _, suffix := range []string{"", "/$value"} {
		require.Equal(t, http.StatusNotFound, client.request(t, "reader", http.MethodGet, missing+suffix, nil, "").Status)
	}
}

func verifyFullElementTreePages(t *testing.T, client environmentReadClient, path string, whole []any) {
	t.Helper()
	page := fetchFullElementTreePage(t, client, "reader", path+"?limit=2")
	require.Len(t, page.Result, 2)
	require.Equal(t, whole[0], page.Result[0])
	require.Equal(t, whole[1], page.Result[1])
	require.NotEmpty(t, page.PagingMetadata.Cursor)
	next := fetchFullElementTreePage(t, client, "reader", path+"?limit=102&cursor="+page.PagingMetadata.Cursor)
	require.Len(t, next.Result, 102)
	require.Equal(t, whole[2], next.Result[0])
	require.Equal(t, whole[103], next.Result[101])
	require.Empty(t, next.PagingMetadata.Cursor)
	core := fetchFullElementTreePage(t, client, "reader", path+"?limit=2&level=core")
	require.Equal(t, page.Result[0], core.Result[0])
	require.Equal(t, page.PagingMetadata.Cursor, core.PagingMetadata.Cursor)
	masked := fetchFullElementTreePage(t, client, "pointMask", path+"?limit=2")
	require.Len(t, masked.Result, 2)
	require.Empty(t, masked.Result[0]["value"])
	require.NotContains(t, masked.Result[1], "value")
	require.Equal(t, page.PagingMetadata.Cursor, masked.PagingMetadata.Cursor)
	empty := fetchFullElementTreePage(t, client, "reader", path+"?cursor="+common.EncodeString("Unknown"))
	require.Empty(t, empty.Result)
	require.Empty(t, empty.PagingMetadata.Cursor)
	hidden := client.request(t, "elementPageOtherModel", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
	require.Empty(t, hidden.Header.Get("ETag"))
}

func fetchFullElementTreePage(t *testing.T, client environmentReadClient, actor, path string) model.GetSubmodelElementsResult {
	t.Helper()
	got := client.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	var result model.GetSubmodelElementsResult
	require.NoError(t, json.Unmarshal(got.Body, &result))
	tag := got.Header.Get("ETag")
	require.NotEmpty(t, tag)
	cached := client.request(t, actor, http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	return result
}

func verifyElementValueTreePages(t *testing.T, client environmentReadClient, path string) {
	t.Helper()
	page := fetchPointSubmodel(t, client, "reader", path+"?limit=2")
	group := map[string]any{"Group": map[string]any{"Child": "nested"}}
	require.Equal(t, []any{group, map[string]any{"P001": "visible"}}, page["result"])
	cursor := page["paging_metadata"].(map[string]any)["cursor"].(string)
	require.NotEmpty(t, cursor)
	masked := fetchPointSubmodel(t, client, "pointMask", path+"?limit=2")
	require.Empty(t, masked["result"])
	require.Equal(t, page["paging_metadata"], masked["paging_metadata"])
	core := fetchPointSubmodel(t, client, "reader", path+"?limit=1&level=core")
	require.Equal(t, []any{group}, core["result"])
	next := fetchPointSubmodel(t, client, "reader", path+"?limit=1&cursor="+cursor)
	require.Equal(t, []any{map[string]any{"P002": "visible"}}, next["result"])
}

func verifyPointSubmodelScope(t *testing.T, client environmentReadClient, id string, visible bool) {
	t.Helper()
	root := "/submodels/" + common.EncodeString(id)
	for _, path := range []string{root, root + "/$value"} {
		if visible {
			fetchPointSubmodel(t, client, "fullViewer", path)
			continue
		}
		require.Equal(t, http.StatusForbidden, client.request(t, "fullViewer", http.MethodGet, path, nil, "").Status)
	}
}

func verifyPointSubmodelBinding(t *testing.T, f *scopeFixture, encodedKey string) {
	t.Helper()
	id := "urn:full:page:01"
	root := "/submodels/" + common.EncodeString(id)
	key, err := hex.DecodeString(encodedKey)
	require.NoError(t, err)
	for _, tc := range []struct{ path, identifier, operation string }{
		{root + "/$value", id, "read_submodel_page_elements"},
		{root, id, "read_submodel_value_page"},
		{root, "urn:full:page:02", "read_submodel_page_elements"},
		{root + "/$value", "urn:full:page:02", "read_submodel_value_page"},
	} {
		t.Run(tc.operation+"/"+tc.path+"/"+tc.identifier, func(t *testing.T) {
			tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": tc.path, "identifier": tc.identifier,
				"elementPath": "", "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}})
			q, args, err := dialect.From(goqu.Func("basyx_enforcement." + tc.operation)).Select(goqu.COUNT("*")).ToSQL()
			require.NoError(t, err)
			var count int
			err = tx.QueryRowContext(t.Context(), q, args...).Scan(&count)
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%v", err)
		})
	}
}
