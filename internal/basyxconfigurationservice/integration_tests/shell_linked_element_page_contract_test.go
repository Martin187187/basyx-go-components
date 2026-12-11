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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func linkedElementPagePath(shell, target, representation string) string {
	path := linkedFullPath(shell, target) + "/submodel-elements"
	if representation != "" {
		path += "/$" + representation
	}
	return path
}

func linkedElementPageRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	rules := []map[string]any{elementReadTestRule("linkedElementPageRow", parent), elementReadTestRule("linkedElementSubtree", parent)}
	for _, suffix := range []string{"", "value", "metadata", "reference"} {
		path := linkedElementPagePath(linkedShellID, linkedValueID, suffix)
		denied := elementReadTestRule("linkedElementPageRow", path)
		denied["FORMULA"] = map[string]any{"$and": []any{denied["FORMULA"], queryFieldEquals("$sm#idShort", "absent")}}
		rules = append(rules, denied, elementReadTestRule("linkedPageTargetOnly", path), elementReadTestRule("linkedMaskedParent", path))
	}
	path := linkedElementPagePath(linkedShellID, linkedValueID, "path")
	return append(rules, elementReadTestRule("linkedPathPageClosed", parent),
		elementReadTestRule("linkedPathPageClosed", path, "$sme.LinkedMeasurements#value", "$sme.LinkedReadings#value"))
}

type linkedElementPageWire struct {
	Paging struct {
		Cursor string `json:"cursor"`
	} `json:"paging_metadata"`
	Result []struct {
		Name string `json:"idShort"`
		Keys []struct {
			Value string `json:"value"`
		} `json:"keys"`
	} `json:"result"`
}

func verifyLinkedElementPages(t *testing.T, guarded bool, clients ...environmentReadClient) {
	t.Helper()
	for _, api := range clients {
		checkLinkedPathPage(t, guarded, api)
		checkLinkedTreePages(t, guarded, api)
		for _, suffix := range []string{"metadata", "reference"} {
			path := linkedElementPagePath(linkedShellID, linkedValueID, suffix)
			checkLinkedElementPagination(t, api, path)
			checkLinkedReferenceStage(t, api, "linkedPageTargetOnly", path, 403, "")
			checkLinkedReferenceStage(t, api, "linkedAll", linkedElementPagePath(linkedShellID, linkedOtherID, suffix), 404, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
			empty := api.request(t, "linkedAll", http.MethodGet, linkedElementPagePath(linkedShellID, linkedEmptyPathID, suffix), nil, "")
			require.Equal(t, http.StatusOK, empty.Status, string(empty.Body))
			require.NotEmpty(t, empty.Header.Get("ETag"))
			var document linkedElementPageWire
			require.NoError(t, json.Unmarshal(empty.Body, &document))
			require.Empty(t, document.Result)
			require.Empty(t, document.Paging.Cursor)
			if guarded {
				checkLinkedReferenceStage(t, api, "linkedElementPageRow", path, 404, "SubmodelNotFound")
				checkLinkedReferenceStage(t, api, "linkedAll", linkedElementPagePath(linkedShellID, linkedMissingID, suffix), 404, "SubmodelNotFound")
			}
		}
	}
}

func checkLinkedElementPagination(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	request := path + "?limit=1"
	var names []string
	for i := 0; i < 3; i++ {
		result := api.request(t, "linkedAll", http.MethodGet, request, nil, "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		require.NotEmpty(t, result.Header.Get("ETag"))
		cached := api.request(t, "linkedAll", http.MethodGet, request, nil, result.Header.Get("ETag"))
		require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
		require.Empty(t, cached.Body)
		require.Equal(t, result.Header.Get("ETag"), cached.Header.Get("ETag"))
		independent := api.request(t, "linkedMaskedParent", http.MethodGet, request, nil, "")
		require.Equal(t, http.StatusOK, independent.Status, string(independent.Body))
		require.JSONEq(t, string(result.Body), string(independent.Body))
		var page linkedElementPageWire
		require.NoError(t, json.Unmarshal(result.Body, &page))
		require.Len(t, page.Result, 1)
		for _, item := range page.Result {
			if item.Name != "" {
				names = append(names, item.Name)
				continue
			}
			require.Len(t, item.Keys, 2)
			for _, key := range item.Keys {
				if key.Value != linkedValueID {
					names = append(names, key.Value)
				}
			}
		}
		if i < 2 {
			require.NotEmpty(t, page.Paging.Cursor)
			request = path + "?limit=1&cursor=" + page.Paging.Cursor
		} else {
			require.Empty(t, page.Paging.Cursor)
		}
	}
	require.Equal(t, []string{"LinkedBytes", "LinkedMeasurements", "LinkedReadings"}, names)
}

func checkLinkedPathPage(t *testing.T, guarded bool, api environmentReadClient) {
	t.Helper()
	path := linkedElementPagePath(linkedShellID, linkedValueID, "path")
	visible := api.request(t, "linkedAll", http.MethodGet, path+"?limit=20", nil, "")
	require.Equal(t, http.StatusOK, visible.Status, string(visible.Body))
	require.NotEmpty(t, visible.Header.Get("ETag"))
	require.Contains(t, string(visible.Body), "LinkedMeasurements.Count")
	require.Contains(t, string(visible.Body), "LinkedReadings[0]")
	core := api.request(t, "linkedAll", http.MethodGet, path+"?limit=20&level=core", nil, "")
	require.Equal(t, http.StatusOK, core.Status, string(core.Body))
	require.JSONEq(t, `{"paging_metadata":{},"result":["LinkedBytes","LinkedMeasurements","LinkedReadings"]}`, string(core.Body))
	if guarded {
		closed := api.request(t, "linkedPathPageClosed", http.MethodGet, path+"?limit=20", nil, "")
		require.Equal(t, http.StatusOK, closed.Status, string(closed.Body))
		require.JSONEq(t, string(core.Body), string(closed.Body))
		require.Equal(t, core.Header.Get("ETag"), closed.Header.Get("ETag"))
	}
	checkLinkedReferenceStage(t, api, "linkedAll", path+"?level=bad", 400, "InvalidLevelParameter")
	checkLinkedReferenceStage(t, api, "linkedAll", linkedElementPagePath(linkedShellID, linkedOtherID, "path")+"?level=bad", 404, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
}

func verifyLinkedElementSubtree(t *testing.T, f *scopeFixture, issuer string, home, other *sql.DB, clients ...environmentReadClient) {
	t.Helper()
	const actor = "linkedElementSubtree"
	grant := linkedResourceGrant(t, f, rebac.TypeSubmodel, linkedValueID, issuer, actor)
	grant.ObjectType = rebac.TypeElement
	grant.ElementPath = "LinkedMeasurements"
	grant.ObjectKey = rebac.ElementKey(grant.ObjectUUID, grant.ElementPath)
	require.True(t, insertGrant(t, other, grant))
	checkLinkedElementSubtreeDenied(t, actor, clients...)
	require.True(t, insertGrant(t, home, grant))
	for _, api := range clients {
		for _, suffix := range []string{"", "value", "metadata", "reference", "path"} {
			path := linkedElementPagePath(linkedShellID, linkedValueID, suffix)
			reply := api.request(t, actor, http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, reply.Status, string(reply.Body))
			require.NotEmpty(t, reply.Header.Get("ETag"))
			require.Contains(t, string(reply.Body), "LinkedMeasurements")
			require.NotContains(t, string(reply.Body), "LinkedReadings")
			require.NotContains(t, string(reply.Body), "LinkedBytes")
			point := linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, suffix)
			verifyLinkedReadValidators(t, api, actor, point)
			sibling := linkedElementPointPath(linkedShellID, linkedValueID, "LinkedReadings[0]", suffix)
			checkLinkedReferenceStage(t, api, actor, sibling, http.StatusForbidden, "")
		}
	}
	removeTestGrant(t, home, grant)
	checkLinkedElementSubtreeDenied(t, actor, clients...)
}

func checkLinkedElementSubtreeDenied(t *testing.T, actor string, clients ...environmentReadClient) {
	t.Helper()
	for _, api := range clients {
		for _, suffix := range []string{"", "value", "metadata", "reference", "path"} {
			checkLinkedReferenceStage(t, api, actor, linkedElementPagePath(linkedShellID, linkedValueID, suffix), http.StatusForbidden, "")
			checkLinkedReferenceStage(t, api, actor, linkedElementPointPath(linkedShellID, linkedValueID, linkedCount, suffix), http.StatusForbidden, "")
		}
	}
}

func checkLinkedTreePages(t *testing.T, guarded bool, api environmentReadClient) {
	t.Helper()
	for _, suffix := range []string{"", "value"} {
		path := linkedElementPagePath(linkedShellID, linkedValueID, suffix)
		checkLinkedTreeContent(t, api, path, suffix == "value")
		checkLinkedCoreDepth(t, api, linkedElementPagePath(linkedShellID, linkedTreeDepthID, suffix))
		checkLinkedReferenceStage(t, api, "linkedPageTargetOnly", path, http.StatusForbidden, "")
		checkLinkedReferenceStage(t, api, "linkedAll", path+"?level=bad", http.StatusBadRequest, "InvalidLevelParameter")
		unlinked := linkedElementPagePath(linkedShellID, linkedOtherID, suffix) + "?level=bad"
		checkLinkedReferenceStage(t, api, "linkedAll", unlinked, http.StatusNotFound, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
		if guarded {
			checkLinkedReferenceStage(t, api, "linkedElementPageRow", path, http.StatusNotFound, "SubmodelNotFound")
			missing := linkedElementPagePath(linkedShellID, linkedMissingID, suffix)
			checkLinkedReferenceStage(t, api, "linkedAll", missing, http.StatusNotFound, "SubmodelNotFound")
		}
	}
}

func checkLinkedTreeContent(t *testing.T, api environmentReadClient, path string, valueOnly bool) {
	t.Helper()
	deep := api.request(t, "linkedAll", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, deep.Status, string(deep.Body))
	require.NotEmpty(t, deep.Header.Get("ETag"))
	require.Contains(t, string(deep.Body), "Count")
	require.NotContains(t, string(deep.Body), "c2FtcGxl")
	core := api.request(t, "linkedAll", http.MethodGet, path+"?level=core", nil, "")
	require.Equal(t, http.StatusOK, core.Status, string(core.Body))
	require.Contains(t, string(core.Body), "Count")
	require.Contains(t, string(core.Body), `"two"`)
	checkLinkedTreePageContinuation(t, api, path)
	withBlob := api.request(t, "linkedAll", http.MethodGet, path+"?extent=withBlobValue", nil, "")
	require.Equal(t, http.StatusOK, withBlob.Status, string(withBlob.Body))
	if valueOnly {
		require.JSONEq(t, string(deep.Body), string(withBlob.Body))
		ignored := api.request(t, "linkedAll", http.MethodGet, path+"?extent=bad", nil, "")
		require.Equal(t, http.StatusOK, ignored.Status, string(ignored.Body))
		require.JSONEq(t, string(deep.Body), string(ignored.Body))
		return
	}
	require.Contains(t, string(withBlob.Body), "c2FtcGxl")
	checkLinkedReferenceStage(t, api, "linkedAll", path+"?extent=bad", http.StatusBadRequest, "InvalidExtentParameter")
}

func checkLinkedCoreDepth(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	deep := api.request(t, "linkedAll", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, deep.Status, string(deep.Body))
	require.Contains(t, string(deep.Body), "Grandchild")
	core := api.request(t, "linkedAll", http.MethodGet, path+"?level=core", nil, "")
	require.Equal(t, http.StatusOK, core.Status, string(core.Body))
	require.Contains(t, string(core.Body), "Immediate")
	require.Contains(t, string(core.Body), "Nested")
	require.NotContains(t, string(core.Body), "Grandchild")
	deepTag, coreTag := deep.Header.Get("ETag"), core.Header.Get("ETag")
	require.NotEmpty(t, deepTag)
	require.NotEmpty(t, coreTag)
	require.NotEqual(t, deepTag, coreTag)
	checkLinkedCorePageValidator(t, api, path+"?level=core", coreTag)
}

func checkLinkedCorePageValidator(t *testing.T, api environmentReadClient, path, tag string) {
	t.Helper()
	cached := api.request(t, "linkedAll", http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Empty(t, cached.Body)
	require.Equal(t, tag, cached.Header.Get("ETag"))
}

func checkLinkedTreePageContinuation(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	first := api.request(t, "linkedAll", http.MethodGet, path+"?limit=1", nil, "")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	var paging struct {
		Page struct {
			Cursor string `json:"cursor"`
		} `json:"paging_metadata"`
		Result []json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(first.Body, &paging))
	require.Len(t, paging.Result, 1)
	require.Contains(t, string(paging.Result[0]), "LinkedBytes")
	require.NotEmpty(t, paging.Page.Cursor)
	nextURL := path + "?limit=1&cursor=" + paging.Page.Cursor
	next := api.request(t, "linkedAll", http.MethodGet, nextURL, nil, "")
	require.Equal(t, http.StatusOK, next.Status, string(next.Body))
	require.Contains(t, string(next.Body), "LinkedMeasurements")
	require.NotContains(t, string(next.Body), "LinkedBytes")
	require.NotEmpty(t, next.Header.Get("ETag"))
	cached := api.request(t, "linkedAll", http.MethodGet, nextURL, nil, next.Header.Get("ETag"))
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Equal(t, next.Header.Get("ETag"), cached.Header.Get("ETag"))
	require.Empty(t, cached.Body)
}

func verifyLinkedTreePageBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	fullPath := linkedElementPagePath(linkedShellID, linkedValueID, "")
	valuePath := linkedElementPagePath(linkedShellID, linkedValueID, "value")
	for _, fixture := range []struct {
		path, extent, projection string
		accepted                 bool
	}{
		{fullPath, "withoutBlobValue", "read_element_full_page", true},
		{valuePath, "", "read_element_value_page", true},
		{fullPath, "withoutBlobValue", "read_element_value_page", false},
		{valuePath, "withBlobValue", "read_element_value_page", false},
		{valuePath, "", "read_element_full_page", false},
	} {
		tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		envelope := map[string]any{"scope": "alpha", "method": "GET", "path": fixture.path, "identifier": linkedValueID,
			"shellIdentifier": linkedShellID, "elementPath": "", "limit": 1, "linkedPathLevel": "deep", "claims": map[string]string{"sub": "linkedAll"}, "subjectKeys": []string{}}
		if fixture.extent != "" {
			envelope["linkedExtent"] = fixture.extent
		}
		bindReadTestEnvelope(t, tx, key, envelope)
		q, args, err := dialect.From(goqu.Func("basyx_enforcement." + fixture.projection)).Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		var rows int64
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(&rows)
		if fixture.accepted {
			require.NoError(t, err)
			require.Positive(t, rows)
		} else {
			require.ErrorContains(t, err, "ENFORCEMENT-TOPPAGE-TARGET")
		}
		require.NoError(t, tx.Rollback())
	}
}
