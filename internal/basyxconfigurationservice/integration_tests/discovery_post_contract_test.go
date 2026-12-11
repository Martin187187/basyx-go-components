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
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const nestedDiscoveryPost = `[{"name":"serial","value":"one","semanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:parent"}],"referredSemanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:nested"}]}},"externalSubjectId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"private"}]},"supplementalSemanticIds":[{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:first"}]},{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:second"}]}]},{"name":"serial","value":"one"}]`

func discoveryPostRules() []any {
	const route = "/lookup/shells/*"
	claim := func(actor string, rights ...string) map[string]any {
		r := elementReadTestRule(actor, route)
		r["ACL"] = map[string]any{"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": rights, "ACCESS": "ALLOW"}
		return r
	}
	writer := claim("point-post", "CREATE", "UPDATE")
	writer["FILTER"] = map[string]any{"FRAGMENT": "$aasdesc#specificAssetIds[].externalSubjectId", "CONDITION": map[string]bool{"$boolean": false}}
	field := func(actor, key string, rights ...string) map[string]any {
		rule := claim(actor, rights...)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"],
			queryFieldEquals("$bd#specificAssetIds[].externalSubjectId.keys[].value", key)}}
		return rule
	}
	return []any{writer, field("field-post", "private", "ALL"), claim("point-create", "CREATE"), claim("point-update", "UPDATE"),
		field("field-create", "private", "CREATE"), field("field-update", "private", "UPDATE"),
		field("field-split", "private", "UPDATE"), field("field-split", "other", "UPDATE"),
		field("field-independent", "private", "UPDATE"), claim("field-independent", "UPDATE")}
}

func seedDiscoveryPostLinks(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	for _, service := range []string{"discoveryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		id := discoveryPostID(service)
		if service == "digitaltwinregistryservice" {
			record := model.AssetAdministrationShellDescriptor{Id: id, IdShort: "PostTarget",
				Endpoints: []model.Endpoint{{Interface: "AAS-3.0", ProtocolInformation: model.ProtocolInformation{Href: "https://assets.example.test/discovery"}}}}
			for _, target := range []string{id, id + ":new", id + ":field-match", id + ":field-mismatch", id + ":field-new"} {
				record.Id = target
				err := insertShellDescriptorFixture(ctx, f.db, record)
				require.NoError(t, err)
			}
		}
		require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, id,
			[]types.ISpecificAssetID{discoveryAsset("kept-if-append", "original", "private")}))
		require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, id+":field-match",
			[]types.ISpecificAssetID{discoveryAsset("existing", "original", "private")}))
		require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, id+":field-mismatch",
			[]types.ISpecificAssetID{discoveryAsset("existing", "original", "other")}))
	}
}

func discoveryPostID(service string) string { return "urn:discovery:post:" + service }

func discoveryPostHTTP(t *testing.T, client environmentReadClient, actor, id, body string, headers map[string]string) testenv.HTTPResult {
	t.Helper()
	requestHeaders := map[string]string{
		"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour)),
		"Content-Type":  "application/json",
	}
	for header, value := range headers {
		requestHeaders[header] = value
	}
	return testenv.DoHTTP(t, http.MethodPost, client.base+discoveryPointPath(id), []byte(body), requestHeaders)
}

func checkDiscoveryPostContract(t *testing.T, pair []environmentReadClient, service string) {
	t.Helper()
	id := discoveryPostID(service)
	before := pair[0].request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	guardedBefore := pair[1].request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	require.Equal(t, before.Body, guardedBefore.Body)
	require.Equal(t, before.Header.Get("ETag"), guardedBefore.Header.Get("ETag"))
	initial := []testenv.HTTPResult{before, guardedBefore}
	for i, client := range pair {
		checkDiscoveryPostDenials(t, client, id, initial[i])
	}
	var posted []testenv.HTTPResult
	var current []testenv.HTTPResult
	for i, client := range pair {
		initialTag := initial[i].Header.Get("ETag")
		if i == 1 {
			denied := discoveryPostHTTP(t, client, "point-create", id, nestedDiscoveryPost, nil)
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		}
		resp := discoveryPostHTTP(t, client, "point-update", id, nestedDiscoveryPost, map[string]string{"If-Match": initialTag})
		require.Equal(t, http.StatusCreated, resp.Status, string(resp.Body))
		require.JSONEq(t, nestedDiscoveryPost, string(resp.Body))
		require.NotEmpty(t, resp.Header.Get("ETag"))
		posted = append(posted, resp)
		got := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		var documents []json.RawMessage
		require.NoError(t, json.Unmarshal(got.Body, &documents))
		if service == "digitaltwinregistryservice" {
			require.Len(t, documents, 3)
			documents = documents[1:]
		}
		raw, err := json.Marshal(documents)
		require.NoError(t, err)
		require.JSONEq(t, nestedDiscoveryPost, string(raw))
		require.NotEmpty(t, got.Header.Get("ETag"))
		require.NotEqual(t, initialTag, got.Header.Get("ETag"))
		writeRevision, _, writeOK := strings.Cut(resp.Header.Get("ETag"), "-")
		readRevision, _, readOK := strings.Cut(got.Header.Get("ETag"), "-")
		require.True(t, writeOK && readOK)
		require.Equal(t, writeRevision, readRevision)
		same := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, got.Header.Get("ETag"))
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Empty(t, same.Body)
		stale := discoveryPostHTTP(t, client, "point-post", id, nestedDiscoveryPost, map[string]string{"If-Match": initialTag})
		require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
		unchanged := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
		require.Equal(t, got.Body, unchanged.Body)
		require.Equal(t, got.Header.Get("ETag"), unchanged.Header.Get("ETag"))
		current = append(current, got)
	}
	assertEquivalentDiscoveryValidators(t, posted[0].Header.Get("ETag"), posted[1].Header.Get("ETag"))
	assertEquivalentDiscoveryValidators(t, current[0].Header.Get("ETag"), current[1].Header.Get("ETag"))
	checkDiscoveryPostCreationAndEmpty(t, pair, service, id, current)
}

func checkDiscoveryPostDenials(t *testing.T, client environmentReadClient, id string, before testenv.HTTPResult) {
	t.Helper()
	for _, check := range []struct {
		actor  string
		header string
		value  string
		status int
	}{
		{"point-all", "If-Match", "*", 403}, {"point-post", "If-Match", `"stale"`, 412}, {"point-post", "If-None-Match", "*", 412},
	} {
		reply := discoveryPostHTTP(t, client, check.actor, id, nestedDiscoveryPost, map[string]string{check.header: check.value})
		require.Equal(t, check.status, reply.Status, string(reply.Body))
		after := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
		require.Equal(t, before.Body, after.Body)
		require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	}
}

func checkDiscoveryPostCreationAndEmpty(t *testing.T, pair []environmentReadClient, service, id string, current []testenv.HTTPResult) {
	t.Helper()
	var created, emptied []string
	for i, client := range pair {
		if i == 1 {
			denied := discoveryPostHTTP(t, client, "point-update", id+":new", nestedDiscoveryPost, nil)
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		}
		newResponse := discoveryPostHTTP(t, client, "point-create", id+":new", nestedDiscoveryPost, map[string]string{"If-None-Match": "*"})
		require.Equal(t, http.StatusCreated, newResponse.Status, string(newResponse.Body))
		created = append(created, newResponse.Header.Get("ETag"))
		noLinks := discoveryPostHTTP(t, client, "point-post", id, "[]", nil)
		require.Equal(t, http.StatusCreated, noLinks.Status, string(noLinks.Body))
		require.JSONEq(t, "[]", string(noLinks.Body))
		emptied = append(emptied, noLinks.Header.Get("ETag"))
		after := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
		require.Equal(t, http.StatusOK, after.Status, string(after.Body))
		if service == "digitaltwinregistryservice" {
			require.Empty(t, noLinks.Header.Get("ETag"))
			require.Equal(t, current[i].Body, after.Body)
			require.Equal(t, current[i].Header.Get("ETag"), after.Header.Get("ETag"))
		} else {
			require.JSONEq(t, "[]", string(after.Body))
		}
	}
	assertEquivalentDiscoveryValidators(t, created[0], created[1])
	assertEquivalentDiscoveryValidators(t, emptied[0], emptied[1])
}

func assertEquivalentDiscoveryValidators(t *testing.T, left, right string) {
	t.Helper()
	if left == "" {
		require.Empty(t, right)
		return
	}
	_, leftRepresentation, leftOK := strings.Cut(left, "-")
	_, rightRepresentation, rightOK := strings.Cut(right, "-")
	require.True(t, leftOK && rightOK, "%q != %q", left, right)
	require.Equal(t, leftRepresentation, rightRepresentation)
}

func checkFieldDiscoveryPost(t *testing.T, client environmentReadClient, service string) {
	t.Helper()
	id := discoveryPostID(service)
	matched, mismatched, missing := id+":field-match", id+":field-mismatch", id+":field-new"
	const other = `[{"name":"new","value":"different","externalSubjectId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"other"}]}}]`
	for _, tc := range []struct {
		actor, target, body string
		headers             map[string]string
	}{
		{"field-post", mismatched, nestedDiscoveryPost, map[string]string{"If-Match": `"stale"`}},
		{"field-create", matched, nestedDiscoveryPost, nil},
		{"field-update", missing, nestedDiscoveryPost, nil},
		{"field-post", missing, other, nil},
	} {
		assertDiscoveryPostDoesNotChange(t, client, tc.actor, tc.target, tc.body, tc.headers)
	}
	if service == "digitaltwinregistryservice" {
		appendResult := discoveryPostHTTP(t, client, "field-split", matched, other, nil)
		require.Equal(t, http.StatusCreated, appendResult.Status, string(appendResult.Body))
		require.JSONEq(t, other, string(appendResult.Body))
	} else {
		assertDiscoveryPostDoesNotChange(t, client, "field-split", matched, other, nil)
		assertDiscoveryPostDoesNotChange(t, client, "field-post", matched, "[]", nil)
	}
	scoped := discoveryPostHTTP(t, client, "field-update", matched, nestedDiscoveryPost, nil)
	require.Equal(t, http.StatusCreated, scoped.Status, string(scoped.Body))
	require.JSONEq(t, nestedDiscoveryPost, string(scoped.Body))
	created := discoveryPostHTTP(t, client, "field-create", missing, nestedDiscoveryPost, map[string]string{"If-None-Match": "*"})
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.JSONEq(t, nestedDiscoveryPost, string(created.Body))
	independent := discoveryPostHTTP(t, client, "field-independent", mismatched, other, nil)
	require.Equal(t, http.StatusCreated, independent.Status, string(independent.Body))
}

func assertDiscoveryPostDoesNotChange(t *testing.T, client environmentReadClient, actor, id, body string, headers map[string]string) {
	t.Helper()
	before := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	denied := discoveryPostHTTP(t, client, actor, id, body, headers)
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	after := client.request(t, "point-all", http.MethodGet, discoveryPointPath(id), nil, "")
	require.Equal(t, before.Status, after.Status)
	if before.Status == http.StatusOK {
		require.Equal(t, before.Body, after.Body)
	}
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
}
