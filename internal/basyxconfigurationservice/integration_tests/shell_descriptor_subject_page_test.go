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
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/stretchr/testify/require"
)

func TestShellDescriptorSubjectPageOnOrdinaryService(t *testing.T) {
	rule := subjectPointRule()
	rule["OBJECTS"] = []map[string]string{{"ROUTE": auth.ShellDescriptorCollection}}
	legacy, guarded, _ := subjectPointServices(t, rule)
	cases := []struct {
		name, actor, cursor string
		ids                 []string
		next                string
	}{
		{"first", "partner", "", shellDescriptorIDs[1:3], shellDescriptorIDs[3]},
		{"next", "partner", shellDescriptorIDs[3], shellDescriptorIDs[3:4], ""},
		{"peer-key", "no-bpn", "", []string{shellDescriptorIDs[1], shellDescriptorIDs[3]}, ""},
		{"unmatched-claim", "unrelated-tenant", "", []string{shellDescriptorIDs[1], shellDescriptorIDs[3]}, ""},
		{"unauthorized-case", "case-mismatch", "", []string{shellDescriptorIDs[1], shellDescriptorIDs[3]}, ""},
		{"empty-claim", "empty-bpn", "", []string{shellDescriptorIDs[1], shellDescriptorIDs[3]}, ""},
		{"missing-cursor", "partner", missingSubjectDescriptor, []string{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := auth.ShellDescriptorCollection + "?limit=2"
			if tc.cursor != "" {
				path += "&cursor=" + common.EncodeString(tc.cursor)
			}
			want := legacy.request(t, tc.actor, http.MethodGet, path, nil, "")
			got := guarded.request(t, tc.actor, http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			require.JSONEq(t, string(want.Body), string(got.Body))
			for _, doc := range assertShellDescriptorPage(t, got.Body, tc.ids, tc.next) {
				require.NotContains(t, doc, "idShort")
			}
			require.Equal(t, want.Header.Get("ETag"), got.Header.Get("ETag"))
			if tag := want.Header.Get("ETag"); tag != "" {
				for _, client := range []environmentReadClient{legacy, guarded} {
					result := client.request(t, tc.actor, http.MethodGet, path, nil, tag)
					require.Equal(t, http.StatusNotModified, result.Status, string(result.Body))
					require.Empty(t, result.Body)
				}
			}
		})
	}
	for _, cursor := range []string{shellDescriptorIDs[2], missingSubjectDescriptor} {
		got := guarded.request(t, "no-bpn", http.MethodGet, auth.ShellDescriptorCollection+"?limit=2&cursor="+common.EncodeString(cursor), nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		assertShellDescriptorPage(t, got.Body, []string{}, "")
	}
	restricted := guarded.request(t, "partner", http.MethodGet, auth.ShellDescriptorCollection+"?assetType="+common.EncodeString("Component"), nil, "")
	require.Equal(t, http.StatusServiceUnavailable, restricted.Status, string(restricted.Body))
}

func assertShellDescriptorPage(t *testing.T, raw []byte, ids []string, next string) []map[string]any {
	t.Helper()
	var page struct {
		Metadata struct {
			Cursor string `json:"cursor"`
		} `json:"paging_metadata"`
		Result []map[string]any `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &page))
	require.NotNil(t, page.Result)
	got := make([]string, 0, len(page.Result))
	for _, doc := range page.Result {
		id, ok := doc["id"].(string)
		require.True(t, ok)
		got = append(got, id)
	}
	require.Equal(t, ids, got)
	require.Equal(t, common.APIPagingMetadata(next).Cursor, page.Metadata.Cursor)
	return page.Result
}
