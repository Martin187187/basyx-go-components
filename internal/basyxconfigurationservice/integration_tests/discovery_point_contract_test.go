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
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
	"net/http"
	"testing"
	"time"
)

func discoveryDeleteHTTP(t *testing.T, client environmentReadClient, actor, id, header, value string) testenv.HTTPResult {
	t.Helper()
	h := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if header != "" {
		h[header] = value
	}
	return testenv.DoHTTP(t, http.MethodDelete, client.base+discoveryPointPath(id), nil, h)
}

func checkDiscoveryDeleteContract(t *testing.T, pair []environmentReadClient, id string) {
	t.Helper()
	for _, client := range pair {
		before := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
		require.Equal(t, http.StatusOK, before.Status, string(before.Body))
		for _, check := range []struct {
			actor, header, value string
			status               int
		}{
			{"point-all", "If-Match", "*", 403}, {"point-delete", "If-Match", `"stale"`, 412},
			{"point-delete", "If-None-Match", "*", 412},
		} {
			r := discoveryDeleteHTTP(t, client, check.actor, id, check.header, check.value)
			require.Equal(t, check.status, r.Status, string(r.Body))
			repeat := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
			require.Equal(t, before.Body, repeat.Body)
			require.Equal(t, before.Header.Get("ETag"), repeat.Header.Get("ETag"))
		}
		r := discoveryDeleteHTTP(t, client, "point-delete", id, "If-Match", before.Header.Get("ETag"))
		require.Equal(t, http.StatusNoContent, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("ETag"))
		require.Empty(t, r.Body)
		second := discoveryDeleteHTTP(t, client, "point-delete", id, "", "")
		require.Equal(t, http.StatusNotFound, second.Status, string(second.Body))
	}
}

func discoveryPointPath(id string) string { return "/lookup/shells/" + common.EncodeString(id) }

func discoveryPointRules() []any {
	const route = "/lookup/shells/*"
	mask := elementReadTestRule("point-mask", route)
	mask["FILTER"] = map[string]any{"FRAGMENT": "$aasdesc#specificAssetIds[].externalSubjectId", "CONDITION": map[string]bool{"$boolean": false}}
	selected := elementReadTestRule("point-key", route)
	selected["FORMULA"] = map[string]any{"$and": []any{selected["FORMULA"], queryFieldEquals(shellDescriptorSubjectField, "BPN-TEST")}}
	union := elementReadTestRule("point-union", route)
	union["FILTER"] = mask["FILTER"]
	unrelated := elementReadTestRule("point-split", route)
	unrelated["FORMULA"] = map[string]any{"$and": []any{unrelated["FORMULA"], queryFieldEquals(shellDescriptorSubjectField, "NO-VISIBLE-KEY")}}
	split := elementReadTestRule("point-split", route)
	split["FILTER"] = mask["FILTER"]
	return []any{elementReadTestRule("point-all", route), mask, selected, union, elementReadTestRule("point-union", route), split, unrelated}
}

func checkDiscoveryPointContract(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	id := shellDescriptorIDs[0]
	for _, tc := range []struct {
		name, actor, id string
		status          int
	}{{"full", "point-all", id, 200}, {"masked", "point-mask", id, 200}, {"two-rules", "point-union", id, 200}, {"independent-rules", "point-split", id, 200}, {"same-entry", "point-key", shellDescriptorIDs[1], 200}, {"readable-empty", "point-all", "urn:entry:empty", 200}, {"missing", "point-all", "urn:entry:absent", 404}, {"no-rights", "get-only", id, 403}} {
		t.Run(tc.name, func(t *testing.T) {
			path := discoveryPointPath(tc.id)
			first := legacy.request(t, tc.actor, http.MethodGet, path, nil, "")
			second := guarded.request(t, tc.actor, http.MethodGet, path, nil, "")
			require.Equal(t, tc.status, first.Status, string(first.Body))
			require.Equal(t, first.Status, second.Status, string(second.Body))
			require.Equal(t, first.Header.Get("ETag"), second.Header.Get("ETag"))
			if tc.status != http.StatusOK {
				return
			}
			require.Equal(t, first.Body, second.Body)
			var assets []map[string]any
			require.NoError(t, json.Unmarshal(second.Body, &assets))
			switch tc.name {
			case "full", "two-rules":
				require.Len(t, assets, 3)
				require.Equal(t, "part", assets[0]["name"])
				require.Contains(t, assets[0], "semanticId")
				require.Contains(t, assets[0], "supplementalSemanticIds")
				require.Contains(t, assets[1], "externalSubjectId")
				require.Equal(t, "globalAssetId", assets[2]["name"])
			case "masked", "independent-rules":
				require.Len(t, assets, 3)
				require.NotContains(t, assets[1], "externalSubjectId")
			case "same-entry":
				require.Len(t, assets, 2)
				require.Equal(t, "badge", assets[1]["name"])
			case "readable-empty":
				require.NotNil(t, assets)
				require.Empty(t, assets)
			}
			for _, client := range []environmentReadClient{legacy, guarded} {
				unchanged := client.request(t, tc.actor, http.MethodGet, path, nil, second.Header.Get("ETag"))
				require.Equal(t, http.StatusNotModified, unchanged.Status)
				require.Empty(t, unchanged.Body)
				headers := map[string]string{"Authorization": "Bearer " + client.issue(tc.actor, "environment-read", time.Now().Add(time.Hour)), "If-Match": `"stale"`}
				stale := testenv.DoHTTP(t, http.MethodGet, client.base+path, nil, headers)
				require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
			}
		})
	}
	hidden := discoveryPointPath(id)
	normal := legacy.request(t, "point-key", http.MethodGet, hidden, nil, "")
	require.Equal(t, http.StatusOK, normal.Status, string(normal.Body))
	require.JSONEq(t, "[]", string(normal.Body))
	require.NotEmpty(t, normal.Header.Get("ETag"))
	for _, id := range []string{id, "urn:entry:empty", "urn:entry:absent"} {
		res := guarded.request(t, "point-key", http.MethodGet, discoveryPointPath(id), nil, normal.Header.Get("ETag"))
		require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
	}
}
