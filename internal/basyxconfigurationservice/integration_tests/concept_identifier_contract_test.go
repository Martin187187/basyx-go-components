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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

var conceptQueryIDs = []string{"urn:concept:A", "urn:concept:B", "urn:concept:C", "urn:concept:D"}

func conceptPointReferences() []any {
	key := func(kind, value string) map[string]string { return map[string]string{"type": kind, "value": value} }
	return []any{
		map[string]any{"type": "ExternalReference", "keys": []any{key("GlobalReference", "urn:related:<&>")}},
		map[string]any{"type": "ModelReference", "keys": []any{key("Submodel", "urn:model"), key("Property", "Reading")},
			"referredSemanticId": map[string]any{"type": "ExternalReference", "keys": []any{key("FragmentReference", "quoted \" fragment")}}},
		map[string]any{"type": "ModelReference", "keys": []any{key("ConceptDescription", "urn:concept:ref")}},
	}
}

func storeConceptQueryModels(t *testing.T, f *scopeFixture) {
	t.Helper()
	for i, id := range conceptQueryIDs {
		name := []string{"First", "Twin", "Third", "Twin"}[i]
		document := map[string]any{"id": id, "idShort": name, "modelType": "ConceptDescription"}
		if id == conceptQueryIDs[2] {
			document["isCaseOf"] = conceptPointReferences()
		}
		if i == 3 {
			document["administration"] = map[string]any{"createdAt": "2021-03-01T10:00:00Z", "updatedAt": "2021-06-01T10:00:00Z"}
			document["embeddedDataSpecifications"] = []any{map[string]any{"dataSpecification": conceptPointReferences()[0], "dataSpecificationContent": map[string]any{"modelType": "DataSpecificationIec61360", "preferredName": []any{map[string]any{"language": "en", "text": "Qualified"}}}}}
		}
		body, err := json.Marshal(document)
		require.NoError(t, err)
		query, args, err := dialect.Insert("concept_description").Rows(goqu.Record{"id": id, "id_short": name, "data": string(body)}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}
}

func conceptIdentifierRules() []map[string]any {
	path := auth.ConceptDescriptionQueryPattern
	twins := elementReadTestRule("conceptTwins", path)
	twins["FORMULA"] = map[string]any{"$and": []any{twins["FORMULA"], queryFieldEquals("$cd#idShort", "Twin")}}
	return append(conceptCollectionRules(), []map[string]any{twins, elementReadTestRule("conceptAll", path), elementReadTestRule("conceptMask", path, "$cd#idShort"),
		elementReadTestRule("conceptAll", "/concept-descriptions/*"), elementReadTestRule("conceptMask", "/concept-descriptions/*", "$cd#idShort")}...)
}

func verifyConceptQueries(t *testing.T, f *scopeFixture, issuer string, clients ...environmentReadClient) {
	t.Helper()
	ids := conceptQueryIDs
	request := func(client environmentReadClient, actor string, selected []string, name, cursor string) (int, []byte) {
		path := auth.ConceptDescriptionQueryPattern + "?limit=2"
		if cursor != "" {
			path += "&cursor=" + common.EncodeString(cursor)
		}
		result := client.request(t, actor, http.MethodPost, path, []byte(resourceQueryBody(t, "$cd", selected, name)), "")
		return result.Status, result.Body
	}
	for _, client := range clients {
		for _, tc := range []struct {
			actor, short, cursor, next string
			selected, want             []string
		}{
			{"conceptAll", "", "", ids[2], ids, ids[:2]},
			{"conceptAll", "", "  " + ids[2] + "  ", "", ids, ids[2:]},
			{"conceptAll", "Twin", ids[2], "", ids[3:], ids[3:]},
			{"conceptTwins", "", "", "", ids, []string{ids[1], ids[3]}},
			{"conceptTwins", "", ids[2], "", ids, []string{}},
			{"conceptTwins", "", "urn:concept:absent", "", ids, []string{}},
			{"conceptMask", "", "", ids[2], ids, ids[:2]},
			{"conceptMask", "Twin", "", "", ids, []string{}},
		} {
			status, body := request(client, tc.actor, tc.selected, tc.short, tc.cursor)
			assertIdentifierResponse(t, status, body, tc.want, tc.next)
		}
	}
	for _, client := range clients {
		verifyConceptPoint(t, client, ids[2])
		verifyConceptCollection(t, client)
	}
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("auth_uuid").Where(goqu.C("id").Eq(ids[2])), &uid))
	g := grant(rebac.ResourceKey(rebac.TypeConceptDescription, uid))
	g.SubjectIssuer, g.SubjectName, g.Relation = issuer, "conceptViewer", "viewer"
	g.SubjectKey = rebac.UserKey(issuer, g.SubjectName)
	alpha, beta := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	assertViewer := func(want []string) {
		for _, client := range clients {
			status, body := request(client, g.SubjectName, ids, "", "")
			assertIdentifierResponse(t, status, body, want, "")
			assertConceptPageIDs(t, client, g.SubjectName, "", want, "", true)
			point := client.request(t, g.SubjectName, http.MethodGet, "/concept-descriptions/"+common.EncodeString(ids[2]), nil, "")
			if len(want) == 0 {
				require.Equal(t, http.StatusForbidden, point.Status, string(point.Body))
			} else {
				require.Equal(t, http.StatusOK, point.Status, string(point.Body))
				require.Contains(t, string(point.Body), "Third")
			}
		}
	}
	require.True(t, insertGrant(t, beta, g))
	assertViewer([]string{})
	require.True(t, insertGrant(t, alpha, g))
	assertViewer(ids[2:3])
	removeTestGrant(t, alpha, g)
	assertViewer([]string{})
	g.SubjectName = "collectionMasked"
	g.SubjectKey = rebac.UserKey(issuer, g.SubjectName)
	checkMasked := func(want []string) {
		for _, c := range clients {
			assertConceptPageIDs(t, c, g.SubjectName, "idShort=Third", want, "", true)
		}
	}
	require.True(t, insertGrant(t, beta, g))
	checkMasked(nil)
	require.True(t, insertGrant(t, alpha, g))
	checkMasked(ids[2:3])
	removeTestGrant(t, alpha, g)
	checkMasked(nil)
}

func verifyConceptPoint(t *testing.T, client environmentReadClient, id string) {
	t.Helper()
	path := "/concept-descriptions/" + common.EncodeString(id)
	for _, tc := range []struct {
		actor string
		short bool
	}{{"conceptAll", true}, {"conceptMask", false}} {
		got := client.request(t, tc.actor, http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		want := map[string]any{"modelType": "ConceptDescription", "id": id, "isCaseOf": conceptPointReferences()}
		if tc.short {
			want["idShort"] = "Third"
		}
		raw, err := json.Marshal(want)
		require.NoError(t, err)
		require.Equal(t, append(raw, '\n'), got.Body)
		tag := got.Header.Get("ETag")
		require.NotEmpty(t, tag)
		same := client.request(t, tc.actor, http.MethodGet, path, nil, tag)
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Empty(t, same.Body)
	}
	missing := client.request(t, "conceptAll", http.MethodGet, "/concept-descriptions/"+common.EncodeString("urn:concept:missing"), nil, "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
}
