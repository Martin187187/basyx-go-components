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

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const metadataPageRoute = "/submodels/$metadata"

func metadataPageRules() []map[string]any {
	reader := elementReadTestRule("metaPager", metadataPageRoute)
	masked := elementReadTestRule("metaMasked", metadataPageRoute, "$sm#idShort", "$sm#semanticId")
	keyed := elementReadTestRule("metaKey", metadataPageRoute, "$sm#semanticId.keys[0]")
	for _, rule := range []map[string]any{masked, keyed} {
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#id", metadataID)}}
	}
	return []map[string]any{reader, masked, keyed}
}

func fetchMetadataPage(t *testing.T, client environmentReadClient, actor, query string) fullPageResult {
	t.Helper()
	return fetchCollectionPage(t, client, actor, metadataPageRoute+query)
}
func fetchCollectionPage(t *testing.T, client environmentReadClient, actor, path string) fullPageResult {
	t.Helper()
	res := client.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	var page fullPageResult
	require.NoError(t, json.Unmarshal(res.Body, &page))
	require.NotNil(t, page.Result)
	require.NotNil(t, page.Metadata)
	return page
}

func verifyMetadataPagePair(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	for _, client := range clients {
		expected := metadataFixture(t, metadataID)
		delete(expected, "submodelElements")
		page := fetchMetadataPage(t, client, "metaPager", "?idShort=MetadataFixture&limit=1")
		require.Equal(t, []map[string]any{expected}, page.Result)
		require.Empty(t, page.Metadata)
		delete(expected, "idShort")
		delete(expected, "semanticId")
		masked := fetchMetadataPage(t, client, "metaMasked", "?limit=1")
		require.Equal(t, []map[string]any{expected}, masked.Result)
		require.Empty(t, masked.Metadata)
		require.Empty(t, fetchMetadataPage(t, client, "metaMasked", "?idShort=MetadataFixture").Result)
		keyed := fetchMetadataPage(t, client, "metaKey", "?limit=1")
		require.Len(t, keyed.Result, 1)
		payload, err := json.Marshal(keyed.Result[0]["semanticId"])
		require.NoError(t, err)
		require.NotContains(t, string(payload), "urn:test:primary:root")
		require.Contains(t, string(payload), "Field")
		require.Contains(t, string(payload), "urn:test:payload:only")
		first := fetchMetadataPage(t, client, "metaPager", "?limit=1&idShort=FullPage")
		require.Equal(t, common.EncodeString("urn:full:page:02"), first.Metadata["cursor"])
		require.Len(t, first.Result, 1)
		require.NotContains(t, first.Result[0], "submodelElements")
		next := fetchMetadataPage(t, client, "metaPager", "?limit=1&idShort=FullPage&cursor="+common.EncodeString("urn:full:page:02"))
		require.Equal(t, "urn:full:page:02", next.Result[0]["id"])
		hidden := fetchMetadataPage(t, client, "metaMasked", "?cursor="+common.EncodeString("urn:full:page:01"))
		missing := fetchMetadataPage(t, client, "metaMasked", "?cursor="+common.EncodeString("urn:full:absent"))
		require.Equal(t, missing, hidden)
		require.Empty(t, hidden.Result)
		require.Empty(t, hidden.Metadata)
	}
}
