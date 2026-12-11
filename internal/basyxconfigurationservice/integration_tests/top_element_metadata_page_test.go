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
	_ "embed"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const topMetadataSuffix = "/submodel-elements/$metadata"

//go:embed testdata/element_metadata_families.json
var extendedMetadataFixture []byte

func completeTopMetadataElements(t *testing.T) []any {
	t.Helper()
	var elements []any
	require.NoError(t, json.Unmarshal(extendedMetadataFixture, &elements))
	return elements
}

func topMetadataRules() []map[string]any {
	path := addressedPathsRoute(groupPathID, topMetadataSuffix)
	point := func(id string) string { return addressedPathsRoute(id, "/submodel-elements/*/$metadata") }
	return []map[string]any{
		elementReadTestRule("topMeta", point(groupPathID)),
		elementReadTestRule("topMeta", point(pathListID("F"))),
		elementReadTestRule("topMeta", point(pathListID("G"))),
		elementReadTestRule("topMetaMasked", point(groupPathID), "$sme.Zed#semanticId", "$sme#value"),
		elementReadTestRule("topMetaEventMasked", point(pathListID("G")), "$sme.EventBroker#semanticId", "$sme#value"),
		elementReadTestRule("topMeta", path), elementReadTestRule("topMetaMasked", path, "$sme.Zed#semanticId", "$sme#value"),
		elementReadTestRule("topMetaUnion", path, "$sme.Zed#semanticId"), elementReadTestRule("topMetaUnion", path),
		elementReadTestRule("topMeta", addressedPathsRoute(pathListID("A"), topMetadataSuffix)),
		elementReadTestRule("topMeta", addressedPathsRoute(pathListID("F"), topMetadataSuffix)),
		elementReadTestRule("topMeta", addressedPathsRoute(pathListID("G"), topMetadataSuffix)),
		elementReadTestRule("topMetaEventMasked", addressedPathsRoute(pathListID("G"), topMetadataSuffix), "$sme.EventBroker#semanticId", "$sme#value"),
	}
}

func verifyTopMetadata(t *testing.T, c environmentReadClient, actor, id, query string, names []string) ([]map[string]any, string, string) {
	t.Helper()
	path := addressedPathsRoute(id, topMetadataSuffix) + query
	got := c.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	var page struct {
		Result   []map[string]any  `json:"result"`
		Metadata map[string]string `json:"paging_metadata"`
	}
	require.NoError(t, json.Unmarshal(got.Body, &page))
	require.NotNil(t, page.Metadata)
	require.Len(t, page.Result, len(names))
	if len(names) == 0 {
		require.JSONEq(t, `{"paging_metadata":{}}`, string(got.Body))
	}
	var returnedNames []string
	for _, element := range page.Result {
		name, ok := element["idShort"].(string)
		require.True(t, ok)
		returnedNames = append(returnedNames, name)
		require.NotContains(t, element, "value")
		require.NotContains(t, element, "valueId")
	}
	require.Equal(t, append([]string(nil), names...), returnedNames)
	tag := got.Header.Get("ETag")
	require.NotEmpty(t, tag)
	cached := c.request(t, actor, http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Empty(t, cached.Body)
	require.Equal(t, tag, cached.Header.Get("ETag"))
	return page.Result, page.Metadata["cursor"], tag
}

func verifyTopMetadataPages(t *testing.T, c environmentReadClient) {
	t.Helper()
	first, cursor, tag := verifyTopMetadata(t, c, "topMeta", groupPathID, "?limit=1", []string{"Group"})
	require.Equal(t, map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Group"}, first[0])
	decoded, err := common.DecodeString(cursor)
	require.NoError(t, err)
	require.Regexp(t, `^Group\|[0-9]+$`, decoded)
	second, next, _ := verifyTopMetadata(t, c, "topMeta", groupPathID, "?limit=1&cursor="+cursor, []string{"Seq"})
	require.Equal(t, map[string]any{"modelType": "SubmodelElementList", "idShort": "Seq", "orderRelevant": false, "typeValueListElement": "Property", "valueTypeListElement": "xs:string"}, second[0])
	_, pathNext, _ := verifyTopMetadata(t, c, "topMeta", groupPathID, "?limit=1&cursor="+common.EncodeString("Group"), []string{"Seq"})
	require.Equal(t, next, pathNext)
	last, end, _ := verifyTopMetadata(t, c, "topMeta", groupPathID, "?limit=1&cursor="+next, []string{"Zed"})
	require.Empty(t, end)
	zed := last[0]
	require.Equal(t, "Property", zed["modelType"])
	require.Equal(t, "xs:string", zed["valueType"])
	require.Equal(t, "CONSTANT", zed["category"])
	require.Equal(t, []any{map[string]any{"language": "en", "text": "Visible label"}}, zed["description"])
	require.Contains(t, zed, "semanticId")
	masked, _, _ := verifyTopMetadata(t, c, "topMetaMasked", groupPathID, "?level=deep", []string{"Group", "Seq", "Zed"})
	restored, _, _ := verifyTopMetadata(t, c, "topMetaUnion", groupPathID, "", []string{"Group", "Seq", "Zed"})
	require.Equal(t, zed, restored[2])
	verifyMetadataPoints(t, c, "topMeta", groupPathID, append(append(first, second...), last...))
	verifyMetadataPoints(t, c, "topMetaMasked", groupPathID, masked)
	delete(zed, "semanticId")
	require.Equal(t, zed, masked[2])
	verifyTopMetadata(t, c, "topMeta", groupPathID, "?cursor="+common.EncodeString("Absent"), nil)
	verifyTopMetadata(t, c, "topMeta", pathListID("A"), "", nil)
	for _, cached := range []string{"", tag, "*"} {
		for _, id := range []string{groupPathID, pathListID("missing")} {
			verifyTopMetadataDenial(t, c, "ownerField", id, cached, http.StatusNotFound)
		}
	}
	missing := c.request(t, "topMeta", http.MethodGet, addressedPathsRoute(groupPathID, "/submodel-elements/Missing/$metadata"), nil, "*")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	require.Empty(t, missing.Header.Get("ETag"))
	verifyTopLeafMetadata(t, c)
}

func verifyTopLeafMetadata(t *testing.T, c environmentReadClient) {
	t.Helper()
	names := []string{"Blob", "Capability", "File", "Lang", "Range", "Ref"}
	kinds := []string{"Blob", "Capability", "File", "MultiLanguageProperty", "Range", "ReferenceElement"}
	leaves, _, _ := verifyTopMetadata(t, c, "topMeta", pathListID("F"), "", names)
	verifyMetadataPoints(t, c, "topMeta", pathListID("F"), leaves)
	for i, leaf := range leaves {
		want := map[string]any{"modelType": kinds[i], "idShort": names[i]}
		if names[i] == "Range" {
			want["valueType"] = "xs:int"
		}
		require.Equal(t, want, leaf)
	}
	_, cursor, _ := verifyTopMetadata(t, c, "topMeta", pathListID("G"), "?limit=1", []string{"Ahead"})
	require.NotEmpty(t, cursor)
	second, _, _ := verifyTopMetadata(t, c, "topMeta", pathListID("G"), "?limit=1&cursor="+cursor, []string{"Annotation"})
	require.Equal(t, "AnnotatedRelationshipElement", second[0]["modelType"])
	verifyExtendedMetadataPage(t, c)
}

func verifyMetadataPoints(t *testing.T, c environmentReadClient, actor, id string, items []map[string]any) {
	t.Helper()
	for _, expected := range items {
		name, ok := expected["idShort"].(string)
		require.True(t, ok)
		path := addressedPathsRoute(id, "/submodel-elements/"+name+"/$metadata")
		got := c.request(t, actor, http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		want, err := json.Marshal(expected)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(got.Body))
		tag := got.Header.Get("ETag")
		require.NotEmpty(t, tag)
		cached := c.request(t, actor, http.MethodGet, path, nil, tag)
		require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
		require.Equal(t, tag, cached.Header.Get("ETag"))
	}
}

func verifyTopMetadataDenial(t *testing.T, c environmentReadClient, actor, id, tag string, status int) {
	t.Helper()
	got := c.request(t, actor, http.MethodGet, addressedPathsRoute(id, topMetadataSuffix), nil, tag)
	require.Equal(t, status, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
}

func verifyTopMetadataSQL(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	verifyExtendedMetadataSQL(t, f, key)
	db := f.service(t, f.protected, "alpha")
	for _, function := range []string{"top_element_page_access(text)", "top_element_page_members(bigint,text[],bigint,text,bigint,jsonb,name,text[],uuid)", "basic_event_metadata(bigint)"} {
		var allowed bool
		q := dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement."+function, "EXECUTE"))
		require.NoError(t, readRow(t, db, q, &allowed))
		require.False(t, allowed, function)
	}
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": addressedPathsRoute(groupPathID, topMetadataSuffix),
		"identifier": groupPathID, "elementPath": "", "limit": 1, "cursor": "Seq", "claims": map[string]string{"sub": "topMetaMasked"}, "subjectKeys": []string{}})
	query, args, err := dialect.From(goqu.Func("basyx_enforcement.read_element_metadata_page").As("document")).Select(goqu.Func("to_jsonb", goqu.I("document"))).ToSQL()
	require.NoError(t, err)
	var raw []byte
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&raw))
	var returned map[string]any
	require.NoError(t, json.Unmarshal(raw, &returned))
	columns := []string{"page_slot", "model_kind", "id_short", "category", "description", "display_name", "embedded_specifications", "supplemental_semantic_ids", "extensions", "qualifiers", "property_value_type", "semantic_payload", "type_metadata", "continuation", "submodel_revision"}
	require.Len(t, returned, len(columns))
	for _, column := range columns {
		require.Contains(t, returned, column)
	}
	require.Equal(t, "Zed", returned["id_short"])
	require.Nil(t, returned["semantic_payload"])
	require.Nil(t, returned["type_metadata"])
	require.NotContains(t, string(raw), "urn:top-metadata:value-id")
	require.NotContains(t, string(raw), "urn:top-metadata:semantic")
}

func verifyExtendedMetadataPage(t *testing.T, c environmentReadClient) {
	t.Helper()
	names := []string{"Ahead", "Annotation", "Entity", "Event", "EventBroker", "Operation", "Relationship"}
	kinds := map[string]string{"Ahead": "Property", "Annotation": "AnnotatedRelationshipElement", "Entity": "Entity", "Event": "BasicEventElement", "EventBroker": "BasicEventElement", "Operation": "Operation", "Relationship": "RelationshipElement"}
	id := pathListID("G")
	rows, _, _ := verifyTopMetadata(t, c, "topMeta", id, "", names)
	masked, _, _ := verifyTopMetadata(t, c, "topMetaEventMasked", id, "", names)
	verifyMetadataPoints(t, c, "topMeta", id, rows)
	verifyMetadataPoints(t, c, "topMetaEventMasked", id, masked)
	byName := map[string]map[string]any{}
	for _, row := range rows {
		name, ok := row["idShort"].(string)
		require.True(t, ok)
		require.Equal(t, kinds[name], row["modelType"])
		if name != "Ahead" {
			require.Equal(t, "CONSTANT", row["category"])
		}
		for _, field := range []string{"observed", "messageBroker", "first", "second", "statements", "entityType", "annotations", "inputVariables", "outputVariables", "inoutputVariables"} {
			require.NotContains(t, row, field)
		}
		byName[name] = row
	}
	simple := byName["Event"]
	require.Equal(t, "output", simple["direction"])
	require.Equal(t, "on", simple["state"])
	require.Equal(t, "topic-visible", simple["messageTopic"])
	require.NotContains(t, simple, "lastUpdate")
	event := byName["EventBroker"]
	require.Equal(t, "input", event["direction"])
	require.Equal(t, "off", event["state"])
	require.Equal(t, "00:00:01", event["minInterval"])
	require.Equal(t, "00:00:05", event["maxInterval"])
	lastUpdate, ok := event["lastUpdate"].(string)
	require.True(t, ok)
	stamp, err := time.Parse(time.RFC3339, lastUpdate)
	require.NoError(t, err)
	require.Equal(t, "2026-01-01T10:00:00Z", stamp.UTC().Format(time.RFC3339))
	require.Contains(t, event, "semanticId")
	require.Equal(t, []any{map[string]any{"language": "en", "text": "Event metadata"}}, event["description"])
	delete(event, "semanticId")
	for _, row := range masked {
		name, ok := row["idShort"].(string)
		require.True(t, ok)
		require.Equal(t, byName[name], row)
	}
}

func verifyExtendedMetadataSQL(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	db := f.service(t, f.protected, "alpha")
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	id := pathListID("G")
	bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": addressedPathsRoute(id, topMetadataSuffix), "identifier": id, "elementPath": "", "limit": 20, "claims": map[string]string{"sub": "topMeta"}, "subjectKeys": []string{}})
	projected := goqu.Func("basyx_enforcement.read_element_metadata_page").As("item")
	query, args, err := dialect.From(projected).Select(goqu.Func("jsonb_agg", goqu.Func("to_jsonb", goqu.I("item")))).ToSQL()
	require.NoError(t, err)
	var raw string
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&raw))
	for _, private := range []string{"ObservedPrivate", "urn:metadata:visible:broker", "FirstPrivate", "SecondPrivate", "AnnotationPrivate", "InputPrivate", "OutputPrivate", "InoutPrivate", "operation-private-value", "StatementPrivate"} {
		require.NotContains(t, raw, private)
	}
	require.Contains(t, raw, "topic-visible")
	require.Contains(t, raw, "Event metadata")
}
