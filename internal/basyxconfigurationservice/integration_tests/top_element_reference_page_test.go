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
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const topReferenceSuffix = "/submodel-elements/$reference"

func topReferenceRules() []map[string]any {
	var rules []map[string]any
	for _, id := range []string{groupPathID, pathListID("A")} {
		path := addressedPathsRoute(id, topReferenceSuffix)
		rules = append(rules, elementReadTestRule("topRef", path), elementReadTestRule("topRefFields", path, "$sme#value", "$sme#idShort"))
	}
	return rules
}

func verifyTopReferences(t *testing.T, c environmentReadClient, actor, id, query string, names []string) (string, string) {
	t.Helper()
	path := addressedPathsRoute(id, topReferenceSuffix) + query
	response := c.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	var got struct {
		Result   []map[string]any  `json:"result"`
		Metadata map[string]string `json:"paging_metadata"`
	}
	require.NoError(t, json.Unmarshal(response.Body, &got))
	require.NotNil(t, got.Result)
	require.NotNil(t, got.Metadata)
	kinds := map[string]string{"Group": "SubmodelElementCollection", "Seq": "SubmodelElementList", "Zed": "Property"}
	want := make([]map[string]any, 0, len(names))
	for _, name := range names {
		want = append(want, map[string]any{"type": "ModelReference", "keys": []any{map[string]any{"type": "Submodel", "value": id}, map[string]any{"type": kinds[name], "value": name}}})
	}
	require.Equal(t, want, got.Result)
	cached := c.request(t, actor, http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Empty(t, cached.Body)
	require.Equal(t, tag, cached.Header.Get("ETag"))
	return got.Metadata["cursor"], tag
}

func verifyTopReferenceDenial(t *testing.T, c environmentReadClient, actor, id, tag string, status int) {
	t.Helper()
	resp := c.request(t, actor, http.MethodGet, addressedPathsRoute(id, topReferenceSuffix), nil, tag)
	require.Equal(t, status, resp.Status, string(resp.Body))
	require.Empty(t, resp.Header.Get("ETag"))
}

func verifyTopReferencePages(t *testing.T, c environmentReadClient) {
	t.Helper()
	cursor, tag := verifyTopReferences(t, c, "topRef", groupPathID, "?limit=1", []string{"Group"})
	decoded, err := common.DecodeString(cursor)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(decoded, "Group|"))
	next, _ := verifyTopReferences(t, c, "topRef", groupPathID, "?limit=1&cursor="+cursor, []string{"Seq"})
	pathOnly, _ := verifyTopReferences(t, c, "topRef", groupPathID, "?limit=1&cursor="+common.EncodeString("Group"), []string{"Seq"})
	require.Equal(t, next, pathOnly)
	for _, query := range []string{"?level=deep", "?level=core", "?level=other"} {
		all, _ := verifyTopReferences(t, c, "topRefFields", groupPathID, query, []string{"Group", "Seq", "Zed"})
		require.Empty(t, all)
	}
	cEnd, _ := verifyTopReferences(t, c, "topRef", groupPathID, "?cursor="+common.EncodeString("Absent"), nil)
	require.Empty(t, cEnd)
	cEmpty, _ := verifyTopReferences(t, c, "topRef", pathListID("A"), "", nil)
	require.Empty(t, cEmpty)
	for _, cached := range []string{tag, "*"} {
		for _, id := range []string{groupPathID, pathListID("missing")} {
			verifyTopReferenceDenial(t, c, "ownerField", id, cached, http.StatusNotFound)
		}
	}
}

func verifyTopReferenceBinding(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	for _, tc := range []struct {
		suffix, fn string
		ok         bool
	}{{topMetadataSuffix, "read_element_reference_page", false}, {topReferenceSuffix, "read_element_metadata_page", false},
		{"/$metadata", "read_element_metadata_page", false}, {addressedPathPage, "read_element_metadata_page", false},
		{topReferenceSuffix, "read_element_reference_page", true}, {topReferenceSuffix, "read_element_path_page", false}, {addressedPathPage, "read_element_reference_page", false}, {"/$reference", "read_element_reference_page", false}} {
		tx, err := f.service(t, f.protected, "alpha").BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": addressedPathsRoute(groupPathID, tc.suffix), "identifier": groupPathID, "elementPath": "", "limit": 1, "claims": map[string]string{"sub": "topRef"}, "subjectKeys": []string{}})
		q, args, err := dialect.From(goqu.Func("basyx_enforcement." + tc.fn)).Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		var count int
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(&count)
		require.NoError(t, tx.Rollback())
		if tc.ok {
			require.NoError(t, err)
			require.Equal(t, 1, count)
		} else {
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", tc.fn, err)
		}
	}
}
