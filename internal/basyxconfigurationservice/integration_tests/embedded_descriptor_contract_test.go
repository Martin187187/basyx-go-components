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
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const embeddedParent = "urn:fixture:embedded-parent"
const embeddedOtherParent = "urn:fixture:embedded-other-parent"
const embeddedRoute = "/shell-descriptors/*/submodel-descriptors/*"
const embeddedPageRoute = "/shell-descriptors/*/submodel-descriptors"
const embeddedEmptyParent = "urn:fixture:embedded-empty-parent"
const embeddedFirst = "urn:fixture:embedded:000"
const embeddedLong = "urn:fixture:embedded:zzz:"
const embeddedSemantic = "urn:fixture:sm-sem"
const embeddedSemanticAlternative = "urn:fixture:sm-sem-alternative"
const embeddedChildrenField = "$aasdesc#submodelDescriptors[]"

var embeddedDiverseLong = diverseEmbeddedDescriptorID()

func diverseEmbeddedDescriptorID() string {
	const prefix = "urn:fixture:embedded:100a:"
	var id strings.Builder
	id.WriteString(prefix)
	for i := range 1400 {
		digest := sha256.Sum256([]byte(fmt.Sprint(i)))
		id.WriteRune('一' + rune(binary.BigEndian.Uint16(digest[:2])%20000))
	}
	return id.String()
}

func storeAddressedEmbeddedDescriptors(t *testing.T, f *scopeFixture) {
	t.Helper()
	var rich model.AssetAdministrationShellDescriptor
	require.NoError(t, rich.UnmarshalJSON([]byte(shellPointDocument)))
	details := rich.SubmodelDescriptors[0]
	rich.Id, rich.IdShort = embeddedParent, "EmbeddedOwner"
	rich.SubmodelDescriptors = make([]model.SubmodelDescriptor, 104)
	for i := range rich.SubmodelDescriptors {
		rich.SubmodelDescriptors[i].Id = fmt.Sprintf("urn:fixture:embedded:%03d", i)
		rich.SubmodelDescriptors[i].IdShort = "Child"
		rich.SubmodelDescriptors[i].Endpoints = details.Endpoints
	}
	details.Id = embeddedFirst
	rich.SubmodelDescriptors[0] = details
	rich.SubmodelDescriptors[3].SemanticId = types.NewReference(types.ReferenceTypesExternalReference,
		[]types.IKey{types.NewKey(types.KeyTypesGlobalReference, embeddedSemanticAlternative)})
	rich.SubmodelDescriptors[5].SemanticId = types.NewReference(types.ReferenceTypesExternalReference,
		[]types.IKey{types.NewKey(types.KeyTypesGlobalReference, embeddedSemanticAlternative)})
	rich.SubmodelDescriptors[102].Id = embeddedLong + strings.Repeat("é", 1500)
	rich.SubmodelDescriptors[103].Id = embeddedDiverseLong
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	err := insertShellDescriptorFixture(ctx, f.db, rich)
	require.NoError(t, err)
	other := model.AssetAdministrationShellDescriptor{Id: embeddedOtherParent, IdShort: "OtherOwner", Endpoints: rich.Endpoints,
		SubmodelDescriptors: []model.SubmodelDescriptor{{Id: embeddedFirst, IdShort: "OtherChild", Endpoints: details.Endpoints}}}
	err = insertShellDescriptorFixture(ctx, f.db, other)
	require.NoError(t, err)
	empty := model.AssetAdministrationShellDescriptor{Id: embeddedEmptyParent, IdShort: "EmptyOwner", Endpoints: rich.Endpoints}
	err = insertShellDescriptorFixture(ctx, f.db, empty)
	require.NoError(t, err)
}

func embeddedDescriptorRules() []map[string]any {
	rules := append(embeddedReadRules(embeddedRoute), embeddedReadRules(embeddedPageRoute)...)
	return append(rules, selectiveEmbeddedReadRules()...)
}

func embeddedReadRules(route string) []map[string]any {
	rules := []map[string]any{elementReadTestRule("embeddedReader", route),
		elementReadTestRule("embeddedOverlap", route, embeddedChildrenField),
		elementReadTestRule("embeddedOverlap", route, embeddedChildrenField+".semanticId"),
		elementReadTestRule("embeddedHidden", route, embeddedChildrenField)}
	for _, condition := range []struct{ actor, field, value string }{
		{"embeddedParentCondition", "$aasdesc#idShort", "OtherOwner"},
		{"embeddedSemantic", embeddedChildrenField + ".semanticId.keys[].value", embeddedSemantic},
		{"embeddedSemanticAlias", "$smdesc#semanticId.keys[].value", embeddedSemantic},
	} {
		rule := elementReadTestRule(condition.actor, route)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(condition.field, condition.value)}}
		rules = append(rules, rule)
	}
	return rules
}

func getAddressedEmbedded(t *testing.T, c environmentReadClient, actor, parent, child, tag string) testenv.HTTPResult {
	t.Helper()
	return c.request(t, actor, http.MethodGet, "/shell-descriptors/"+common.EncodeString(parent)+"/submodel-descriptors/"+common.EncodeString(child), nil, tag)
}

func verifyAddressedEmbedded(t *testing.T, c environmentReadClient) {
	t.Helper()
	for _, id := range []string{embeddedFirst, "urn:fixture:embedded:099", "urn:fixture:embedded:100", "urn:fixture:embedded:101", embeddedDiverseLong, embeddedLong + strings.Repeat("é", 1500)} {
		res := getAddressedEmbedded(t, c, "embeddedReader", embeddedParent, id, "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		var object map[string]any
		require.NoError(t, json.Unmarshal(res.Body, &object))
		require.Equal(t, id, object["id"])
		require.NotEmpty(t, res.Header.Get("ETag"))
		same := getAddressedEmbedded(t, c, "embeddedReader", embeddedParent, id, res.Header.Get("ETag"))
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Empty(t, same.Body)
	}
	first := getAddressedEmbedded(t, c, "embeddedReader", embeddedParent, embeddedFirst, "")
	other := getAddressedEmbedded(t, c, "embeddedReader", embeddedOtherParent, embeddedFirst, "")
	require.Equal(t, http.StatusOK, other.Status, string(other.Body))
	require.Contains(t, string(first.Body), embeddedSemantic)
	require.Contains(t, string(other.Body), "OtherChild")
	require.NotEqual(t, first.Header.Get("ETag"), other.Header.Get("ETag"))
	partial := getAddressedEmbedded(t, c, "embeddedOverlap", embeddedParent, embeddedFirst, "")
	require.Equal(t, http.StatusOK, partial.Status, string(partial.Body))
	require.NotContains(t, string(partial.Body), `"semanticId"`)
	require.Contains(t, string(partial.Body), "embedded description")
	for _, actor := range []string{"embeddedSemantic", "embeddedSemanticAlias"} {
		same := getAddressedEmbedded(t, c, actor, embeddedParent, embeddedFirst, "")
		require.Equal(t, http.StatusOK, same.Status, string(same.Body))
		require.Equal(t, first.Body, same.Body)
		require.Equal(t, first.Header.Get("ETag"), same.Header.Get("ETag"))
		missing := getAddressedEmbedded(t, c, actor, embeddedParent, "urn:fixture:embedded:100", "")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
		require.Empty(t, missing.Header.Get("ETag"))
	}
	cases := []struct{ actor, parent, child string }{
		{"embeddedReader", embeddedParent + ":missing", embeddedFirst},
		{"embeddedReader", embeddedOtherParent, "urn:fixture:embedded:100"},
		{"embeddedHidden", embeddedParent, embeddedFirst},
		{"embeddedParentCondition", embeddedParent, embeddedFirst},
	}
	var message string
	for _, tc := range cases {
		missing := getAddressedEmbedded(t, c, tc.actor, tc.parent, tc.child, "*")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
		require.Empty(t, missing.Header.Get("ETag"))
		var problem struct{ Messages []struct{ Text string } }
		require.NoError(t, json.Unmarshal(missing.Body, &problem))
		require.Len(t, problem.Messages, 1)
		if message == "" {
			message = problem.Messages[0].Text
		}
		require.Equal(t, message, problem.Messages[0].Text)
	}
	denied := getAddressedEmbedded(t, c, "embeddedOutsider", embeddedParent, embeddedFirst, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
}

func verifyEmbeddedDescriptorScopes(t *testing.T, f *scopeFixture, issuer string, clients ...environmentReadClient) {
	t.Helper()
	var parentUID string
	ds := dialect.From("aas_descriptor").Join(goqu.T("descriptor"), goqu.On(goqu.I("aas_descriptor.descriptor_id").Eq(goqu.I("descriptor.id")))).
		Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(embeddedParent))
	require.NoError(t, readRow(t, f.db, ds, &parentUID))
	actor := "embeddedRelationship"
	edge := grant(rebac.ResourceKey(rebac.TypeAASDescriptor, parentUID))
	edge.SubjectIssuer, edge.SubjectName, edge.Relation = issuer, actor, "viewer"
	edge.SubjectKey = rebac.UserKey(issuer, actor)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), edge))
	for _, c := range clients {
		result := getAddressedEmbedded(t, c, actor, embeddedParent, embeddedFirst, "")
		require.Equal(t, http.StatusForbidden, result.Status, string(result.Body))
		page := getEmbeddedDescriptorPage(t, c, actor, embeddedParent, "", "")
		require.Equal(t, http.StatusForbidden, page.Status, string(page.Body))
	}
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), edge))
	for _, c := range clients {
		result := getAddressedEmbedded(t, c, actor, embeddedParent, embeddedFirst, "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		require.Contains(t, string(result.Body), embeddedSemantic)
		page := getEmbeddedDescriptorPage(t, c, actor, embeddedParent, "", "")
		checkEmbeddedPage(t, page, []string{embeddedFirst, "urn:fixture:embedded:001"}, "urn:fixture:embedded:002")
	}
}

func getEmbeddedDescriptorPage(t *testing.T, client environmentReadClient, actor, parent, cursor, tag string) testenv.HTTPResult {
	t.Helper()
	params := url.Values{"limit": {"2"}}
	if cursor != "" {
		params.Set("cursor", common.EncodeString(cursor))
	}
	path := "/shell-descriptors/" + common.EncodeString(parent) + "/submodel-descriptors?" + params.Encode()
	return client.request(t, actor, http.MethodGet, path, nil, tag)
}

type embeddedDescriptorWirePage struct {
	Result []map[string]any `json:"result"`
	Paging struct {
		Cursor string `json:"cursor"`
	} `json:"paging_metadata"`
}

func checkEmbeddedPage(t *testing.T, res testenv.HTTPResult, ids []string, next string) embeddedDescriptorWirePage {
	t.Helper()
	require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	require.NotEmpty(t, res.Header.Get("ETag"))
	var page embeddedDescriptorWirePage
	require.NoError(t, json.Unmarshal(res.Body, &page))
	require.NotNil(t, page.Result)
	require.Len(t, page.Result, len(ids))
	for i, id := range ids {
		require.Equal(t, id, page.Result[i]["id"])
	}
	if next != "" {
		next = common.EncodeString(next)
	}
	require.Equal(t, next, page.Paging.Cursor)
	return page
}

func verifyEmbeddedDescriptorPage(t *testing.T, c environmentReadClient) {
	t.Helper()
	const r = "embeddedReader"
	first := getEmbeddedDescriptorPage(t, c, r, embeddedParent, "", "")
	page := checkEmbeddedPage(t, first, []string{embeddedFirst, "urn:fixture:embedded:001"}, "urn:fixture:embedded:002")
	require.Contains(t, page.Result[0], "semanticId")
	next := getEmbeddedDescriptorPage(t, c, r, embeddedParent, "urn:fixture:embedded:002", "")
	checkEmbeddedPage(t, next, []string{"urn:fixture:embedded:002", "urn:fixture:embedded:003"}, "urn:fixture:embedded:004")
	require.NotEqual(t, first.Header.Get("ETag"), next.Header.Get("ETag"))
	match := getEmbeddedDescriptorPage(t, c, r, embeddedParent, "", first.Header.Get("ETag"))
	require.Equal(t, http.StatusNotModified, match.Status, string(match.Body))
	require.Empty(t, match.Body)
	hidden := getEmbeddedDescriptorPage(t, c, "embeddedOverlap", embeddedParent, "", "")
	filtered := checkEmbeddedPage(t, hidden, []string{embeddedFirst, "urn:fixture:embedded:001"}, "urn:fixture:embedded:002")
	require.NotContains(t, filtered.Result[0], "semanticId")
	require.Contains(t, filtered.Result[0], "description")
	require.NotEqual(t, first.Header.Get("ETag"), hidden.Header.Get("ETag"))
	visibleChild := getEmbeddedDescriptorPage(t, c, "embeddedSemantic", embeddedParent, "", "")
	checkEmbeddedPage(t, visibleChild, []string{embeddedFirst}, "")
	for _, anchor := range []string{"urn:fixture:embedded:001", "urn:fixture:missing"} {
		excluded := getEmbeddedDescriptorPage(t, c, "embeddedSemantic", embeddedParent, anchor, "")
		checkEmbeddedPage(t, excluded, []string{}, "")
	}
	checkEmbeddedPage(t, getEmbeddedDescriptorPage(t, c, r, embeddedEmptyParent, "", ""), []string{}, "")
	checkEmbeddedPage(t, getEmbeddedDescriptorPage(t, c, "embeddedHidden", embeddedParent, "", ""), []string{}, "")
	verifyEmbeddedPageParentVisibility(t, c)
	verifyEmbeddedPageLongCursor(t, c)
	verifySelectiveEmbeddedRead(t, c)
}

func verifyEmbeddedPageLongCursor(t *testing.T, c environmentReadClient) {
	t.Helper()
	const reader = "embeddedReader"
	const before = "urn:fixture:embedded:099"
	const next = "urn:fixture:embedded:101"
	start := getEmbeddedDescriptorPage(t, c, reader, embeddedParent, before, "")
	checkEmbeddedPage(t, start, []string{before, "urn:fixture:embedded:100"}, embeddedDiverseLong)
	cross := getEmbeddedDescriptorPage(t, c, reader, embeddedParent, embeddedDiverseLong, "")
	checkEmbeddedPage(t, cross, []string{embeddedDiverseLong, next}, embeddedLong+strings.Repeat("é", 1500))
	hidden := getEmbeddedDescriptorPage(t, c, "embeddedSemantic", embeddedParent, embeddedDiverseLong, "")
	checkEmbeddedPage(t, hidden, []string{}, "")
}

func verifyEmbeddedPageParentVisibility(t *testing.T, c environmentReadClient) {
	t.Helper()
	missing := getEmbeddedDescriptorPage(t, c, "embeddedReader", embeddedParent+":missing", "", "*")
	hidden := getEmbeddedDescriptorPage(t, c, "embeddedParentCondition", embeddedParent, "", "*")
	var expected string
	for _, result := range []testenv.HTTPResult{missing, hidden} {
		require.Equal(t, http.StatusNotFound, result.Status, string(result.Body))
		require.Empty(t, result.Header.Get("ETag"))
		messages := struct{ Messages []struct{ Text string } }{}
		require.NoError(t, json.Unmarshal(result.Body, &messages))
		require.Len(t, messages.Messages, 1)
		if expected == "" {
			expected = messages.Messages[0].Text
		}
		require.Equal(t, expected, messages.Messages[0].Text)
	}
	denied := getEmbeddedDescriptorPage(t, c, "embeddedOutsider", embeddedParent, "", "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
}

func selectiveEmbeddedReadRules() []map[string]any {
	field := embeddedChildrenField + ".semanticId.keys[].value"
	primary := queryFieldEquals(field, embeddedSemantic)
	alternative := queryFieldEquals("$smdesc#semanticId.keys[].value", embeddedSemanticAlternative)
	actorRule := func(actor string, condition map[string]any) map[string]any {
		rule := elementReadTestRule(actor, embeddedPageRoute)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], condition}}
		return rule
	}
	alternatives := map[string]any{"$or": []any{primary, alternative}}
	return []map[string]any{
		actorRule("embeddedKeyUnion", primary), actorRule("embeddedKeyUnion", alternative),
		actorRule("embeddedKeyOR", alternatives), actorRule("embeddedKeyFallback", primary),
		elementReadTestRule("embeddedKeyFallback", embeddedPageRoute, embeddedChildrenField+".semanticId"),
	}
}

func verifySelectiveEmbeddedRead(t *testing.T, client environmentReadClient) {
	t.Helper()
	const second = "urn:fixture:embedded:003"
	const third = "urn:fixture:embedded:005"
	parent := embeddedParent
	for _, actor := range []string{"embeddedKeyUnion", "embeddedKeyOR"} {
		page := getEmbeddedDescriptorPage(t, client, actor, parent, "", "")
		checkEmbeddedPage(t, page, []string{embeddedFirst, second}, third)
		following := getEmbeddedDescriptorPage(t, client, actor, parent, third, "")
		checkEmbeddedPage(t, following, []string{third}, "")
		excluded := getEmbeddedDescriptorPage(t, client, actor, parent, "urn:fixture:embedded:001", "")
		missing := getEmbeddedDescriptorPage(t, client, actor, parent, "urn:fixture:embedded:missing", "")
		checkEmbeddedPage(t, excluded, []string{}, "")
		require.Equal(t, missing.Body, excluded.Body)
		require.Equal(t, missing.Header.Get("ETag"), excluded.Header.Get("ETag"))
	}
	fallback := getEmbeddedDescriptorPage(t, client, "embeddedKeyFallback", parent, "", "")
	page := checkEmbeddedPage(t, fallback, []string{embeddedFirst, "urn:fixture:embedded:001"}, "urn:fixture:embedded:002")
	require.Contains(t, page.Result[0], "semanticId")
}
