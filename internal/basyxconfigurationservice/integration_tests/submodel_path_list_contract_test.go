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
	"net/url"
	"strconv"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const pathListRoute = "/submodels/$path"
const groupPathID = "urn:zz:path-page:B"

func pathListID(suffix string) string { return "urn:zz:path-page:" + suffix }

func seedSubmodelPathList(t *testing.T, f *scopeFixture) {
	t.Helper()
	property := func(name string) map[string]any {
		p := map[string]any{"modelType": "Property", "valueType": "xs:string", "value": "demo"}
		if name != "" {
			p["idShort"] = name
		}
		return p
	}
	group := map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Group", "value": []any{property("Child"), property("Leaf")}}
	list := map[string]any{"modelType": "SubmodelElementList", "idShort": "Seq", "typeValueListElement": "Property", "valueTypeListElement": "xs:string", "value": []any{property(""), property("")}}
	zed := property("Zed")
	zed["semanticId"] = singlePageReference("urn:top-metadata:semantic")
	zed["valueId"] = singlePageReference("urn:top-metadata:value-id")
	zed["category"] = "CONSTANT"
	zed["description"] = []any{map[string]any{"language": "en", "text": "Visible label"}}
	list["orderRelevant"] = false
	for _, item := range []struct {
		suffix, short string
		elements      []any
	}{
		{"D", "PathPageWanted", []any{property("After"), property("Common")}}, {"A", "PathPageEmpty", nil},
		{"E", "PathPageOther", []any{property("End")}}, {"C", "PathPageOther", []any{property("Common")}},
		{"B", "PathPageWanted", []any{group, list, zed}},
		{"G", "MetadataPageMixed", append([]any{property("Ahead")}, completeTopMetadataElements(t)...)},
		{"F", "PathPageLeafKinds", []any{
			map[string]any{"modelType": "Blob", "idShort": "Blob", "contentType": "application/octet-stream"},
			map[string]any{"modelType": "Capability", "idShort": "Capability"},
			map[string]any{"modelType": "File", "idShort": "File", "contentType": "text/plain"},
			map[string]any{"modelType": "MultiLanguageProperty", "idShort": "Lang"},
			map[string]any{"modelType": "Range", "idShort": "Range", "valueType": "xs:int", "min": "1", "max": "3"},
			map[string]any{"modelType": "ReferenceElement", "idShort": "Ref", "value": singlePageReference("urn:path:kind")},
		}},
	} {
		doc := map[string]any{"modelType": "Submodel", "id": pathListID(item.suffix), "idShort": item.short}
		if item.elements != nil {
			doc["submodelElements"] = item.elements
		}
		if item.suffix == "B" {
			doc["semanticId"] = singlePageReference("urn:path:kind")
		}
		if item.suffix == "D" {
			doc["supplementalSemanticIds"] = []any{singlePageReference("urn:path:kind")}
		}
		model, err := jsonization.SubmodelFromJsonable(doc)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
}

func submodelPathListRules() []map[string]any {
	var rules []map[string]any
	for _, profile := range []struct {
		actor string
		masks []string
	}{
		{"paths", nil}, {"pathClosed", []string{"$sme.Group#value", "$sme.Seq#value"}},
		{"pathGlobal", []string{"$sme#value"}}, {"pathRestored", []string{"$sme#value"}}, {"pathRestored", nil},
		{"pathNoName", []string{"$sm#idShort"}}, {"pathNoSemantic", []string{"$sm#semanticId"}},
	} {
		for _, suffix := range []string{"A", "B", "C", "D", "E"} {
			rule := elementReadTestRule(profile.actor, pathListRoute, profile.masks...)
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#id", pathListID(suffix))}}
			rules = append(rules, rule)
		}
	}
	limited := elementReadTestRule("pathOnlyWanted", pathListRoute)
	limited["FORMULA"] = map[string]any{"$and": []any{limited["FORMULA"], queryFieldEquals("$sm#idShort", "PathPageWanted")}}
	typed := elementReadTestRule("pathLeafKinds", pathListRoute)
	typed["FORMULA"] = map[string]any{"$and": []any{typed["FORMULA"], queryFieldEquals("$sm#id", pathListID("F"))}}
	return append(rules, limited, typed)
}

func pathCursorParam(t *testing.T, root, path string) string {
	t.Helper()
	v := map[string]string{"submodelCursor": root}
	if path != "" {
		v["pathCursor"] = path
	}
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return common.EncodeString(string(data))
}

func assertPathList(t *testing.T, client environmentReadClient, subject string, params url.Values, want []string) string {
	t.Helper()
	got := client.request(t, subject, http.MethodGet, pathListRoute+"?"+params.Encode(), nil, `"ignored-list-tag"`)
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
	var page struct {
		Result   []string          `json:"result"`
		Metadata map[string]string `json:"paging_metadata"`
	}
	require.NoError(t, json.Unmarshal(got.Body, &page))
	require.Equal(t, want, page.Result)
	require.NotNil(t, page.Metadata)
	if page.Metadata["cursor"] == "" {
		require.Empty(t, page.Metadata)
	}
	return page.Metadata["cursor"]
}

func verifyPathWalk(t *testing.T, c environmentReadClient) {
	t.Helper()
	deep := []string{"Group", "Group.Child", "Group.Leaf", "Seq", "Seq[0]", "Seq[1]", "Zed", "Common", "After", "Common", "End"}
	core := []string{"Group", "Seq", "Zed", "Common", "After", "Common", "End"}
	for _, mode := range []struct {
		level string
		want  []string
	}{{"core", core}, {"deep", deep}} {
		for _, limit := range []int{1, 2, 4} {
			p := url.Values{"limit": {strconv.Itoa(limit)}, "level": {mode.level}}
			for i := 0; i < len(mode.want); i += limit {
				end := min(i+limit, len(mode.want))
				next := assertPathList(t, c, "paths", p, mode.want[i:end])
				if end == len(mode.want) {
					require.Empty(t, next)
				} else {
					require.NotEmpty(t, next)
					p.Set("cursor", next)
				}
			}
		}
	}
	for _, actor := range []string{"pathClosed", "pathGlobal"} {
		require.Empty(t, assertPathList(t, c, actor, nil, core))
	}
	require.Empty(t, assertPathList(t, c, "pathRestored", nil, deep))
}

func verifyPathListErrors(t *testing.T, client environmentReadClient) {
	t.Helper()
	for _, params := range []url.Values{{"limit": {"-1"}}, {"level": {"future"}}, {"semanticId": {"not-a-reference"}}, {"cursor": {common.EncodeString(`{"submodelCursor":"abc","unexpected":true}`)}}} {
		got := client.request(t, "paths", http.MethodGet, pathListRoute+"?"+params.Encode(), nil, "")
		require.Equal(t, http.StatusBadRequest, got.Status, string(got.Body))
	}
}

func verifyPathSelectors(t *testing.T, c environmentReadClient) {
	t.Helper()
	kind := encodedReferenceParameter(t, singlePageReference("urn:path:kind"))
	commonPaths := []string{"Group", "Group.Child", "Group.Leaf", "Seq", "Seq[0]", "Seq[1]", "Zed", "After", "Common"}
	for _, p := range []url.Values{{"idShort": {"PathPageWanted"}}, {"semanticId": {kind}}, {"idShort": {"PathPageWanted"}, "semanticId": {kind}}} {
		require.Empty(t, assertPathList(t, c, "paths", p, commonPaths))
	}
	require.Empty(t, assertPathList(t, c, "pathNoSemantic", url.Values{"semanticId": {kind}}, []string{"After", "Common"}))
	require.Empty(t, assertPathList(t, c, "pathNoName", url.Values{"idShort": {"PathPageWanted"}}, []string{}))
	for _, path := range []string{"", "Common"} {
		p := url.Values{"idShort": {"PathPageWanted"}, "cursor": {pathCursorParam(t, pathListID("C"), path)}}
		require.Empty(t, assertPathList(t, c, "paths", p, []string{"After", "Common"}))
	}
	for _, root := range []string{pathListID("C"), pathListID("C-missing")} {
		require.Empty(t, assertPathList(t, c, "pathOnlyWanted", url.Values{"cursor": {pathCursorParam(t, root, "")}}, []string{}))
	}
	for _, path := range []string{"Group.Child", "Group.Missing", "Group.Child|99999999"} {
		require.Empty(t, assertPathList(t, c, "pathClosed", url.Values{"cursor": {pathCursorParam(t, groupPathID, path)}}, []string{"Common", "After", "Common", "End"}))
	}
}

func verifyPathParentGrant(t *testing.T, f *scopeFixture, issuer string, client environmentReadClient) {
	t.Helper()
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(groupPathID)), &uid))
	const actor = "pathGlobal"
	g := rebac.Grant{ObjectKey: rebac.ElementKey(uid, "Group"), ObjectType: rebac.TypeElement, ObjectUUID: uid, ElementPath: "Group",
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, actor), SubjectIssuer: issuer, SubjectName: actor, CreatedBy: "path-page-contract"}
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	query := url.Values{"idShort": {"PathPageWanted"}}
	closed := []string{"Group", "Seq", "Zed", "After", "Common"}
	require.Empty(t, assertPathList(t, client, actor, query, closed))
	require.True(t, insertGrant(t, alpha, g))
	require.Empty(t, assertPathList(t, client, actor, query, []string{"Group", "Group.Child", "Group.Leaf", "Seq", "Zed", "After", "Common"}))
	removeTestGrant(t, alpha, g)
	require.Empty(t, assertPathList(t, client, actor, query, closed))
}

func verifyPathListScope(t *testing.T, f *scopeFixture, issuer string, first, second environmentReadClient) {
	t.Helper()
	for _, c := range []environmentReadClient{first, second} {
		verifyPathWalk(t, c)
		require.Empty(t, assertPathList(t, c, "pathLeafKinds", nil, []string{"Blob", "Capability", "File", "Lang", "Range", "Ref"}))
		verifyPathListErrors(t, c)
		verifyPathSelectors(t, c)
	}
	verifyPathParentGrant(t, f, issuer, first)
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(pathListID("C"))), &uid))
	g := grant(rebac.ResourceKey("submodel", uid))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "viewer", rebac.UserKey(issuer, "pathScope"), issuer, "pathScope"
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	require.Empty(t, assertPathList(t, first, "pathScope", nil, []string{}))
	require.True(t, insertGrant(t, alpha, g))
	for _, c := range []environmentReadClient{first, second} {
		require.Empty(t, assertPathList(t, c, "pathScope", nil, []string{"Common"}))
	}
	removeTestGrant(t, alpha, g)
	require.Empty(t, assertPathList(t, second, "pathScope", nil, []string{}))
}
