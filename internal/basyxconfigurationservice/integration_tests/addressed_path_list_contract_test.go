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
	"encoding/hex"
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

const addressedRootPaths = "/$path"
const addressedPathPage = "/submodel-elements/$path"
const addressedShapeID = "urn:zz:addressed-path:shape"

func seedAddressedPathShape(t *testing.T, f *scopeFixture) {
	t.Helper()
	entity := map[string]any{"modelType": "Entity", "idShort": "Unsupported", "entityType": "CoManagedEntity"}
	group := map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Group", "value": []any{entity}}
	model, err := jsonization.SubmodelFromJsonable(map[string]any{"modelType": "Submodel", "id": addressedShapeID, "idShort": "PathShape", "submodelElements": []any{group}})
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func addressedPathsRoute(id, suffix string) string {
	return "/submodels/" + common.EncodeString(id) + suffix
}

func addressedPathRules() []map[string]any {
	var rules []map[string]any
	for _, policy := range []struct {
		actor string
		masks []string
	}{
		{"ownerPaths", nil}, {"ownerClosed", []string{"$sme.Group#value", "$sme.Seq#value"}},
		{"ownerRestored", []string{"$sme#value"}}, {"ownerRestored", nil},
	} {
		for _, suffix := range []string{addressedRootPaths, addressedPathPage} {
			rules = append(rules, elementReadTestRule(policy.actor, addressedPathsRoute(groupPathID, suffix), policy.masks...))
		}
	}
	for _, suffix := range []string{addressedRootPaths, addressedPathPage} {
		rules = append(rules, elementReadTestRule("ownerEmpty", addressedPathsRoute(pathListID("A"), suffix)))
		rules = append(rules, elementReadTestRule("shape", addressedPathsRoute(addressedShapeID, suffix)),
			elementReadTestRule("closedShape", addressedPathsRoute(addressedShapeID, suffix), "$sme.Group#value"))
	}
	selected := elementReadTestRule("ownerField", "/submodels/*")
	selected["FORMULA"] = map[string]any{"$and": []any{selected["FORMULA"], queryFieldEquals("$sm#idShort", "PathPageOther")}}
	rules = append(rules, selected)
	return append(rules, elementReadTestRule("rootOnly", addressedPathsRoute(groupPathID, addressedRootPaths)), elementReadTestRule("pageOnly", addressedPathsRoute(groupPathID, addressedPathPage)))
}

type ownerPathResponse struct {
	Paths        []string
	Cursor, ETag string
}

func ownerPathCall(t *testing.T, c environmentReadClient, actor, id, suffix string, params url.Values) ownerPathResponse {
	t.Helper()
	got := c.request(t, actor, http.MethodGet, addressedPathsRoute(id, suffix)+"?"+params.Encode(), nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	res := ownerPathResponse{ETag: got.Header.Get("ETag")}
	if suffix == addressedRootPaths {
		require.NoError(t, json.Unmarshal(got.Body, &res.Paths))
	} else {
		var page struct {
			Result   []string          `json:"result"`
			Metadata map[string]string `json:"paging_metadata"`
		}
		require.NoError(t, json.Unmarshal(got.Body, &page))
		require.NotNil(t, page.Metadata)
		res.Paths, res.Cursor = page.Result, page.Metadata["cursor"]
	}
	return res
}

func verifyOwnerPathReads(t *testing.T, c environmentReadClient) {
	t.Helper()
	deep := []string{"Group", "Group.Child", "Group.Leaf", "Seq", "Seq[0]", "Seq[1]", "Zed"}
	top := []string{"Group", "Seq", "Zed"}
	for _, suffix := range []string{addressedRootPaths, addressedPathPage} {
		for _, tc := range []struct {
			actor string
			p     url.Values
			paths []string
		}{
			{"ownerPaths", nil, deep}, {"ownerPaths", url.Values{"level": {"core"}}, top}, {"ownerClosed", nil, top}, {"ownerRestored", nil, deep},
		} {
			got := ownerPathCall(t, c, tc.actor, groupPathID, suffix, tc.p)
			require.Equal(t, tc.paths, got.Paths)
			require.NotEmpty(t, got.ETag)
			same := c.request(t, tc.actor, http.MethodGet, addressedPathsRoute(groupPathID, suffix)+"?"+tc.p.Encode(), nil, got.ETag)
			require.Equal(t, http.StatusNotModified, same.Status)
			require.Empty(t, same.Body)
		}
		empty := ownerPathCall(t, c, "ownerEmpty", pathListID("A"), suffix, nil)
		require.Equal(t, []string{}, empty.Paths)
		require.Empty(t, empty.Cursor)
		require.NotEmpty(t, empty.ETag)
		unchanged := c.request(t, "ownerEmpty", http.MethodGet, addressedPathsRoute(pathListID("A"), suffix), nil, empty.ETag)
		require.Equal(t, http.StatusNotModified, unchanged.Status, string(unchanged.Body))
		require.Empty(t, unchanged.Body)
		require.Equal(t, empty.ETag, unchanged.Header.Get("ETag"))
	}
	for _, op := range []struct{ actor, granted, denied string }{{"rootOnly", addressedRootPaths, addressedPathPage}, {"pageOnly", addressedPathPage, addressedRootPaths}} {
		allowed := ownerPathCall(t, c, op.actor, groupPathID, op.granted, nil)
		require.Equal(t, deep, allowed.Paths)
		denied := c.request(t, op.actor, http.MethodGet, addressedPathsRoute(groupPathID, op.denied), nil, allowed.ETag)
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Empty(t, denied.Header.Get("ETag"))
	}
	for _, suffix := range []string{addressedRootPaths, addressedPathPage} {
		t.Run("rootVisibility"+suffix, func(t *testing.T) {
			visible := ownerPathCall(t, c, "ownerPaths", groupPathID, suffix, nil)
			require.NotEmpty(t, visible.ETag)
			compareAddressedPathDenials(t, c, suffix, visible.ETag)
			require.Equal(t, []string{"Group"}, ownerPathCall(t, c, "shape", addressedShapeID, suffix, url.Values{"level": {"core"}}).Paths)
			require.Equal(t, []string{"Group"}, ownerPathCall(t, c, "closedShape", addressedShapeID, suffix, nil).Paths)
			unqualified := c.request(t, "shape", http.MethodGet, addressedPathsRoute(addressedShapeID, suffix), nil, "")
			require.Equal(t, http.StatusServiceUnavailable, unqualified.Status, string(unqualified.Body))
		})
	}
	verifyOwnerPathWalk(t, c, deep)
}

func compareAddressedPathDenials(t *testing.T, c environmentReadClient, suffix, previous string) {
	t.Helper()
	for _, id := range []string{groupPathID, groupPathID + "-missing"} {
		for _, validator := range []string{"", previous, "*"} {
			res := c.request(t, "ownerField", http.MethodGet, addressedPathsRoute(id, suffix), nil, validator)
			require.Equal(t, http.StatusNotFound, res.Status, string(res.Body))
			require.Empty(t, res.Header.Get("ETag"))
			var detail struct {
				Messages []struct{ Code, CorrelationID, Text string }
			}
			require.NoError(t, json.Unmarshal(res.Body, &detail))
			require.Len(t, detail.Messages, 1)
			require.Equal(t, "404", detail.Messages[0].Code)
			require.Contains(t, detail.Messages[0].CorrelationID, "SubmodelNotFound")
			require.Equal(t, "404 Not Found: "+id, detail.Messages[0].Text)
		}
	}
}

func verifyOwnerPathWalk(t *testing.T, c environmentReadClient, deep []string) {
	t.Helper()
	for _, limit := range []int{1, 2, 4} {
		params := url.Values{"limit": {strconv.Itoa(limit)}}
		for i := 0; i < len(deep); i += limit {
			got := ownerPathCall(t, c, "ownerPaths", groupPathID, addressedPathPage, params)
			end := min(i+limit, len(deep))
			require.Equal(t, deep[i:end], got.Paths)
			if end == len(deep) {
				require.Empty(t, got.Cursor)
			} else {
				require.NotEmpty(t, got.Cursor)
				params.Set("cursor", got.Cursor)
			}
		}
	}
	for _, cursor := range []string{"Group.Child", "Missing", "Group.Child|123456789"} {
		got := ownerPathCall(t, c, "ownerClosed", groupPathID, addressedPathPage, url.Values{"cursor": {common.EncodeString(cursor)}})
		require.Equal(t, []string{}, got.Paths)
		require.Empty(t, got.Cursor)
	}
}

func verifyAddressedPathScope(t *testing.T, f *scopeFixture, issuer, key string, first, second environmentReadClient) {
	t.Helper()
	for _, c := range []environmentReadClient{first, second} {
		verifyOwnerPathReads(t, c)
		verifyTopReferencePages(t, c)
		verifyTopMetadataPages(t, c)
	}
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(groupPathID)), &uid))
	const actor = "subtreePaths"
	g := rebac.Grant{ObjectKey: rebac.ElementKey(uid, "Group"), ObjectType: rebac.TypeElement, ObjectUUID: uid, ElementPath: "Group",
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, actor), SubjectIssuer: issuer, SubjectName: actor, CreatedBy: "addressed-path-fixture"}
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, beta, g))
	denied := first.request(t, actor, http.MethodGet, addressedPathsRoute(groupPathID, addressedPathPage), nil, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	verifyTopReferenceDenial(t, first, actor, groupPathID, "", http.StatusForbidden)
	verifyTopMetadataDenial(t, first, actor, groupPathID, "", http.StatusForbidden)
	require.True(t, insertGrant(t, alpha, g))
	nested := g
	nested.ElementPath = "Group.Child"
	nested.ObjectKey = rebac.ElementKey(uid, nested.ElementPath)
	require.True(t, insertGrant(t, alpha, nested))
	var previous string
	for _, c := range []environmentReadClient{first, second} {
		denied = c.request(t, actor, http.MethodGet, addressedPathsRoute(groupPathID, addressedRootPaths), nil, "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		verifyTopReferences(t, c, actor, groupPathID, "", []string{"Group"})
		verifyTopMetadata(t, c, actor, groupPathID, "", []string{"Group"})
		got := ownerPathCall(t, c, actor, groupPathID, addressedPathPage, nil)
		previous = got.ETag
		require.Equal(t, []string{"Group", "Group.Child", "Group.Leaf"}, got.Paths)
		core := ownerPathCall(t, c, actor, groupPathID, addressedPathPage, url.Values{"level": {"core"}})
		require.Equal(t, []string{"Group"}, core.Paths)
	}
	removeTestGrant(t, alpha, g)
	verifyTopReferences(t, first, actor, groupPathID, "", nil)
	verifyTopMetadata(t, first, actor, groupPathID, "", nil)
	require.Equal(t, []string{"Group.Child"}, ownerPathCall(t, first, actor, groupPathID, addressedPathPage, nil).Paths)
	removeTestGrant(t, alpha, nested)
	verifyTopReferenceDenial(t, second, actor, groupPathID, previous, http.StatusForbidden)
	verifyTopMetadataDenial(t, second, actor, groupPathID, previous, http.StatusForbidden)
	denied = second.request(t, actor, http.MethodGet, addressedPathsRoute(groupPathID, addressedPathPage), nil, previous)
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	signingKey, err := hex.DecodeString(key)
	require.NoError(t, err)
	verifyOwnerPathBinding(t.Context(), t, f, signingKey)
	verifyTopReferenceBinding(t, f, signingKey)
	verifyTopMetadataSQL(t, f, signingKey)
}

func verifyOwnerPathBinding(ctx context.Context, t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	for _, tc := range []struct {
		suffix, function string
		limit            bool
		accepted         bool
	}{
		{addressedRootPaths, "read_submodel_root_paths", false, true},
		{addressedPathPage, "read_element_path_page", true, true},
		{addressedRootPaths, "read_element_path_page", true, false},
		{addressedPathPage, "read_submodel_root_paths", false, false},
		{addressedRootPaths, "read_submodel_root_paths", true, false},
		{addressedPathPage, "read_element_path_page", false, false},
		{"/$reference", "read_submodel_root_paths", false, false},
	} {
		tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		payload := map[string]any{"method": "GET", "path": addressedPathsRoute(groupPathID, tc.suffix), "scope": "alpha", "identifier": groupPathID, "elementPath": "", "claims": map[string]string{"sub": "ownerPaths"}, "subjectKeys": []string{}}
		if tc.limit {
			payload["limit"] = 2
		}
		bindReadTestEnvelope(t, tx, key, payload)
		q, args, err := dialect.From(goqu.Func("basyx_enforcement." + tc.function)).Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		var count int
		err = tx.QueryRowContext(ctx, q, args...).Scan(&count)
		require.NoError(t, tx.Rollback())
		if tc.accepted {
			require.NoError(t, err)
			require.Positive(t, count)
		} else {
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", tc.function, err)
		}
	}
}
