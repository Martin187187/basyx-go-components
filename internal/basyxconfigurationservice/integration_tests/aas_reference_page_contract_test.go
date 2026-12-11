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
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func shellReferenceKeyRule(actor, route, fragment, key string, match *bool) map[string]any {
	rule := elementReadTestRule(actor, route, fragment)
	filter := rule["FILTER"].(map[string]any)
	filter["CONDITION"] = map[string]any{"$eq": []map[string]string{
		{"$field": "$aas#submodels[].keys[].value"}, {"$strVal": key},
	}}
	if match != nil {
		filter["MATCH"] = *match
	}
	return rule
}

func shellPageRules() []map[string]any {
	rules := shellReferenceSelectionRules(shellRefsPath(shellReferenceID))
	for _, id := range []string{shellReferenceID, shellReferenceID + ":absent"} {
		rule := elementReadTestRule("excludedShellParent", shellRefsPath(id))
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aas#idShort", "Other")}}
		rules = append(rules, rule)
	}
	return append(rules, elementReadTestRule("emptyShellParent", shellRefsPath(decoratedAssetShell)))
}

func shellReferenceSelectionRules(path string) []map[string]any {
	row, owner := true, false
	const references, keys = "$aas#submodels[]", "$aas#submodels[].keys[]"
	return []map[string]any{
		elementReadTestRule("hiddenPage", path, references),
		elementReadTestRule("visiblePage", path),
		shellReferenceKeyRule("ownerPage", path, references, "urn:visible:A", &owner),
		shellReferenceKeyRule("defaultPage", path, references, "urn:visible:A", nil),
		shellReferenceKeyRule("unmatchedOwner", path, references, "urn:public:absent", &owner),
		shellReferenceKeyRule("selectedPage", path, references, "urn:visible:A", &row),
		shellReferenceKeyRule("selectedPage", path, references, "urn:visible:B", &row),
		shellReferenceKeyRule("ownerKeys", path, keys, "urn:visible:B", &owner),
		shellReferenceKeyRule("rowKeys", path, keys, "urn:visible:B", &row),
		shellReferenceKeyRule("mixedPage", path, references, "urn:visible:A", &row),
		shellReferenceKeyRule("mixedPage", path, keys, "urn:visible:B", &row),
		shellReferenceKeyRule("restoredPage", path, references, "urn:visible:A", &row),
		shellReferenceKeyRule("restoredPage", path, keys, "urn:visible:B", &row),
		elementReadTestRule("restoredPage", path),
		elementReadTestRule("splitHidden", path, references), elementReadTestRule("splitHidden", path, keys),
	}
}

func TestNormalShellListReferenceMatchModes(t *testing.T) {
	f := newFixture(t)
	storeShellReferenceFixture(t, f, shellReferenceID, "Published")
	ids := []string{"urn:fixture:first", "urn:visible:A", "urn:visible:B", "urn:fixture:last"}
	for _, id := range ids {
		storeMetadataFixture(t, f, types.NewSubmodel(id))
	}
	visible := []string{"urn:visible:A", "urn:visible:B"}
	cases := []struct {
		actor string
		want  []string
	}{
		{"hiddenPage", []string{}}, {"visiblePage", ids},
		{"ownerPage", ids}, {"defaultPage", ids}, {"unmatchedOwner", []string{}},
		{"selectedPage", visible}, {"ownerKeys", ids}, {"rowKeys", []string{"urn:visible:B"}},
		{"mixedPage", visible}, {"restoredPage", ids},
	}
	rules := shellReferenceSelectionRules("/shells")
	for _, tc := range cases {
		rules = append(rules, elementReadTestRule(tc.actor, "/submodels/*"))
	}
	routes := chi.NewRouter()
	routes.Get("/shells", func(http.ResponseWriter, *http.Request) {})
	routes.Get("/submodels/{submodelIdentifier}/$reference", func(http.ResponseWriter, *http.Request) {})
	policy, err := abacpolicy.NewRepository(f.db, "alpha", routes, "")
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = policy.ImportPolicyAndActivate(t.Context(), raw, "shell-list-match")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}})
	shells := shellReferenceRouter(t, f.db, policy, nil, false)
	models := guardedTestRouter(t, f, policy, nil, false)
	for _, tc := range cases {
		t.Run(tc.actor, func(t *testing.T) {
			for _, id := range ids {
				allowed := rootReferenceRequest(ctx, models, tc.actor, id, "")
				require.Equal(t, 200, allowed.Code, allowed.Body.String())
			}
			got := resourceRepresentationRequest(ctx, shells, tc.actor, "/shells?idShort=Published", "")
			require.Equal(t, 200, got.Code, got.Body.String())
			var list struct {
				Result []struct {
					Submodels []struct{ Keys []struct{ Value string } }
				}
			}
			require.NoError(t, json.Unmarshal(got.Body.Bytes(), &list))
			require.Len(t, list.Result, 1)
			keys := []string{}
			for _, ref := range list.Result[0].Submodels {
				require.Len(t, ref.Keys, 1)
				keys = append(keys, ref.Keys[0].Value)
			}
			require.Equal(t, tc.want, keys)
		})
	}
}

func shellRefsPath(id string) string {
	return "/shells/" + common.EncodeString(id) + "/submodel-refs"
}

func checkShellParentVisibility(t *testing.T, get func(string, string, string) (int, string, []byte)) {
	t.Helper()
	visible := shellRefsPath(shellReferenceID) + "?limit=1"
	code, previous, body := get("visiblePage", visible, "")
	require.Equal(t, http.StatusOK, code, string(body))
	require.NotEmpty(t, previous)
	for _, id := range []string{shellReferenceID, shellReferenceID + ":absent"} {
		for _, cached := range []string{"", previous, "*"} {
			code, etag, body := get("excludedShellParent", shellRefsPath(id)+"?limit=1", cached)
			require.Equal(t, http.StatusNotFound, code, string(body))
			require.Empty(t, etag)
		}
	}
	empty := shellRefsPath(decoratedAssetShell) + "?limit=1"
	code, etag, body := get("emptyShellParent", empty, "")
	require.Equal(t, http.StatusOK, code, string(body))
	require.NotEmpty(t, etag)
	var page struct {
		Paging map[string]string `json:"paging_metadata"`
		Result []json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(body, &page))
	require.Empty(t, page.Paging)
	require.Empty(t, page.Result)
	for _, cached := range []string{etag, "*"} {
		code, same, body := get("emptyShellParent", empty, cached)
		require.Equal(t, http.StatusNotModified, code, string(body))
		require.Equal(t, etag, same)
		require.Empty(t, body)
	}
}

func checkShellPage(t *testing.T, get func(string, string, string) (int, string, []byte)) {
	t.Helper()
	checkShellParentVisibility(t, get)
	root := "/shells/" + common.EncodeString(shellReferenceID) + "/submodel-refs?limit=1"
	read := func(actor, path, want string) (string, string) {
		t.Helper()
		status, etag, body := get(actor, path, "")
		require.Equal(t, 200, status, string(body))
		require.NotEmpty(t, etag)
		var page struct {
			Paging map[string]string `json:"paging_metadata"`
			Result []json.RawMessage `json:"result"`
		}
		require.NoError(t, json.Unmarshal(body, &page))
		if want == "" {
			require.Empty(t, page.Result)
			require.Empty(t, page.Paging)
		} else {
			require.Len(t, page.Result, 1)
			expected, err := json.Marshal(map[string]any{"type": "ModelReference", "keys": []map[string]string{{"type": "Submodel", "value": want}}})
			require.NoError(t, err)
			require.JSONEq(t, string(expected), string(page.Result[0]))
		}
		same, _, empty := get(actor, path, etag)
		require.Equal(t, 304, same)
		require.Empty(t, empty)
		return page.Paging["cursor"], etag
	}
	cursor, first := read("selectedPage", root, "urn:visible:A")
	require.NotEmpty(t, cursor)
	end, last := read("selectedPage", root+"&cursor="+url.QueryEscape(cursor), "urn:visible:B")
	require.Empty(t, end)
	require.NotEqual(t, first, last)
	read("ownerPage", root, "urn:fixture:first")
	read("defaultPage", root, "urn:fixture:first")
	read("ownerKeys", root, "urn:fixture:first")
	read("rowKeys", root, "urn:visible:B")
	mixed, _ := read("mixedPage", root, "urn:visible:A")
	require.Equal(t, cursor, mixed)
	mixedEnd, _ := read("mixedPage", root+"&cursor="+url.QueryEscape(mixed), "urn:visible:B")
	require.Empty(t, mixedEnd)
	restored, _ := read("restoredPage", root, "urn:fixture:first")
	require.NotEmpty(t, restored)
	split, _ := read("splitHidden", root, "")
	require.Empty(t, split)
	read("unmatchedOwner", root, "")
	read("hiddenPage", root, "")
	visible, _ := read("visiblePage", root, "urn:fixture:first")
	require.NotEmpty(t, visible)
	require.NotEqual(t, visible, cursor)
	second, _ := read("visiblePage", root+"&cursor="+url.QueryEscape(visible), "urn:visible:A")
	hiddenCursor, _ := read("visiblePage", root+"&cursor="+url.QueryEscape(second), "urn:visible:B")
	require.NotEmpty(t, hiddenCursor)
	read("selectedPage", root+"&cursor="+url.QueryEscape(hiddenCursor), "")
	read("mixedPage", root+"&cursor="+url.QueryEscape(hiddenCursor), "")
	read("selectedPage", root+"&cursor="+common.EncodeString("999999999"), "")

	status, _, _ := get("denied", root, first)
	require.Equal(t, 403, status)
	status, _, _ = get("selectedPage", root+"&cursor="+common.EncodeString("not numeric"), "")
	require.Equal(t, 400, status)
}

func checkPageRole(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	login := f.service(t, f.protected, "alpha")
	for _, tc := range []struct {
		actor, suffix string
		present       bool
	}{{"hiddenPage", "/submodel-refs", true}, {"selectedPage", "/submodel-refs", true}, {"mixedPage", "/submodel-refs", true}, {"splitHidden", "/submodel-refs", true}, {"reader", "/$reference", false}} {
		tx, err := login.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": "/shells/" + common.EncodeString(shellReferenceID) + tc.suffix, "identifier": shellReferenceID, "elementPath": "", "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}, "limit": 1})
		ds := dialect.From(goqu.Func("basyx_enforcement.read_shell_reference_page"))
		if tc.present {
			var payload []byte
			var next sql.NullString
			recorderSQL(t, tx, ds.Select("identifiers", "next_cursor"), &payload, &next)
			if tc.actor == "hiddenPage" || tc.actor == "splitHidden" {
				require.JSONEq(t, "[]", string(payload))
				require.False(t, next.Valid)
			} else {
				require.JSONEq(t, `["urn:visible:A"]`, string(payload))
				require.True(t, next.Valid)
			}
		} else {
			var count int
			recorderSQL(t, tx, ds.Select(goqu.COUNT("*")), &count)
			require.Zero(t, count)
		}
		require.NoError(t, tx.Rollback())
	}
}
