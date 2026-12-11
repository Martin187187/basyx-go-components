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
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const dtrStockWriteID = "urn:fixture:dtr-stock:descriptor"
const dtrStockBPN = "BPN-TEST"

func dtrStockWritesAndLookups(t *testing.T, source string) []byte {
	t.Helper()
	root, err := os.OpenRoot("../../..")
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(source)
	require.NoError(t, err)
	var rawPolicy map[string]any
	require.NoError(t, json.Unmarshal(raw, &rawPolicy))
	policy := rawPolicy["AllAccessPermissionRules"].(map[string]any)
	rules := policy["rules"].([]any)
	require.Len(t, rules, 6)
	projection := rules[4].(map[string]any)
	require.NotEmpty(t, projection["FILTERLIST"])
	policy["rules"] = append(rules[:4:4], rules[5])
	workload, err := json.Marshal(rawPolicy)
	require.NoError(t, err)
	return workload
}

func dtrStockWriteTokenIssuer(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	roles := map[string]any{
		"viewer": []string{"view_digital_twin"}, "creator": []string{"add_digital_twin"},
		"editor": []string{"update_digital_twin"}, "deleter": []string{"delete_digital_twin"},
		"malformed": "add_digital_twin", "wrong-role": []string{"add_digital_twinExtra"},
	}
	return issuer, func(actor, audience string, expiry time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": actor, "exp": expiry.Unix()}
		if role, present := roles[actor]; present {
			claims["role"] = role
		}
		if actor == "partner" || actor == "outsider" {
			claims["Edc-Bpn"] = map[string]string{"partner": dtrStockBPN, "outsider": "OTHER-BPN"}[actor]
		}
		return sign(claims)
	}
}

func TestDTRShippedWriteAndDiscoveryDependencies(t *testing.T) {
	t.Parallel()
	first := dtrStockWritesAndLookups(t, "cmd/digitaltwinregistryservice/config/access_rules/access-rules.json")
	second := dtrStockWritesAndLookups(t, "examples/BaSyxDigitalTwinRegistryExample/security_env/access-rules.json")
	require.JSONEq(t, string(first), string(second))
	issuer, issue := dtrStockWriteTokenIssuer(t)
	for _, fixture := range []struct {
		name   string
		policy []byte
	}{{"command-policy", first}, {"example-policy", second}} {
		t.Run(fixture.name, func(t *testing.T) {
			legacy, guarded := newFixture(t), newFixture(t)
			_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
			_, err := publisher.ImportPolicyAndActivate(t.Context(), fixture.policy, "stock-dtr-write-and-lookup-dependencies")
			require.NoError(t, err)
			pinned := append(append([]string{}, protected...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "GENERAL_ENABLEIMPLICITCASTS=false",
				"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", fixture.policy), "POSTGRES_DSN="+legacy.url.String())
			protected = append(protected, "GENERAL_ENABLEIMPLICITCASTS=false")
			binary := processBinary(t, "digitaltwinregistryservice")
			for _, arm := range []struct {
				name string
				f    *scopeFixture
				env  []string
			}{{"flag-off", legacy, pinned}, {"guarded", guarded, protected}} {
				t.Run(arm.name, func(t *testing.T) {
					api := environmentReadClient{base: startPolicyService(t, binary, arm.env), issue: issue}
					verifyStockDTRDescriptorWrites(t, arm.f, api)
					verifyStockDTRDiscoveryRoutes(t, arm.f, api)
				})
			}
		})
	}
}

func stockDTRAsset(name, value, key string) map[string]any {
	asset := map[string]any{"name": name, "value": value}
	if key != "" {
		asset["externalSubjectId"] = map[string]any{"type": "ExternalReference", "keys": []map[string]string{{"type": "GlobalReference", "value": key}}}
	}
	return asset
}

func stockDTRChild(id, label string) map[string]any {
	return map[string]any{"id": id, "idShort": label, "endpoints": []map[string]any{{"interface": "SUBMODEL-3.0",
		"protocolInformation": map[string]string{"href": "https://fixture.invalid/submodels/" + id}}}}
}

func stockDTRDescriptorDocument(t *testing.T, replacement bool) []byte {
	t.Helper()
	document := map[string]any{"id": dtrStockWriteID, "idShort": "Original", "createdAt": shellDescriptorPutCreatedAt,
		"globalAssetId": "urn:asset:stock-original", "specificAssetIds": []any{stockDTRAsset("serial", "original", dtrStockBPN)},
		"submodelDescriptors": []any{stockDTRChild("childA", "Old"), stockDTRChild("childB", "Unchanged"), stockDTRChild("childRemoved", "Remove")}}
	if replacement {
		document["id"], document["idShort"], document["createdAt"] = "urn:body-id-is-replaced", "Updated", "2025-12-02T10:00:00Z"
		document["globalAssetId"] = "urn:asset:stock-updated"
		document["specificAssetIds"] = []any{stockDTRAsset("serial", "updated", dtrStockBPN)}
		document["submodelDescriptors"] = []any{stockDTRChild("childB", "Unchanged"), stockDTRChild("childA", "Changed"), stockDTRChild("childNew", "New")}
		document["description"] = []map[string]string{{"language": "en", "text": "updated"}}
	}
	body, err := json.Marshal(document)
	require.NoError(t, err)
	return body
}

func stockDTRChildIdentity(t *testing.T, f *scopeFixture, root int64) map[string]int64 {
	t.Helper()
	stmt, args, err := dialect.From("submodel_descriptor").Select("id", "descriptor_id").Where(goqu.C("aas_descriptor_id").Eq(root)).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), stmt, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	out := make(map[string]int64)
	for rows.Next() {
		var id string
		var physical int64
		require.NoError(t, rows.Scan(&id, &physical))
		out[id] = physical
	}
	require.NoError(t, rows.Err())
	return out
}

func verifyStockDTRDescriptorWrites(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	path := ownedMatchRoute(dtrStockWriteID)
	payload := stockDTRDescriptorDocument(t, false)
	for _, actor := range []string{"editor", "malformed", "wrong-role", "partner"} {
		res := api.request(t, actor, http.MethodPost, "/shell-descriptors", payload, "")
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	created := api.request(t, "creator", http.MethodPost, "/shell-descriptors", payload, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	root := readRootDescriptorIdentity(t, f, dtrStockWriteID)
	children := stockDTRChildIdentity(t, f, root.id)
	entry := readRootDiscoveryIdentity(t, f, dtrStockWriteID)
	before := api.request(t, "viewer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	previousDiscovery := descriptorDeleteRevision(t, f, "discoveryEntry", dtrStockWriteID)
	updated := rootDescriptorPutRequest(t, api, "editor", path, stockDTRDescriptorDocument(t, true), "If-Match", before.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, updated.Status, string(updated.Body))
	after := api.request(t, "viewer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, after.Status, string(after.Body))
	require.Equal(t, shellDescriptorPutCreatedAt, ownedMatchCanonicalDates(t, after.Body)["createdAt"])
	require.NotEqual(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
	require.Equal(t, root, readRootDescriptorIdentity(t, f, dtrStockWriteID))
	require.Equal(t, entry, readRootDiscoveryIdentity(t, f, dtrStockWriteID))
	require.Greater(t, descriptorDeleteRevision(t, f, "discoveryEntry", dtrStockWriteID), previousDiscovery)
	changed := stockDTRChildIdentity(t, f, root.id)
	require.Equal(t, children["childA"], changed["childA"])
	require.Equal(t, children["childB"], changed["childB"])
	require.NotContains(t, changed, "childRemoved")
	require.Positive(t, changed["childNew"])
}

func verifyStockDTRDiscoveryRoutes(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	point := discoveryPointPath(dtrStockWriteID)
	privateLink := stockDTRAsset("badge", "private", dtrStockBPN)
	payload, err := json.Marshal([]any{privateLink})
	require.NoError(t, err)
	before := api.request(t, "viewer", http.MethodGet, point, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	blocked := api.request(t, "partner", http.MethodPost, point, payload, "")
	require.Equal(t, http.StatusForbidden, blocked.Status, string(blocked.Body))
	added := api.request(t, "editor", http.MethodPost, point, payload, "")
	require.Equal(t, http.StatusCreated, added.Status, string(added.Body))
	require.JSONEq(t, string(payload), string(added.Body))
	stored := api.request(t, "viewer", http.MethodGet, point, nil, "")
	require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
	require.NotEqual(t, before.Header.Get("ETag"), stored.Header.Get("ETag"))
	require.Contains(t, string(stored.Body), "private")
	require.Equal(t, http.StatusForbidden, api.request(t, "partner", http.MethodGet, point, nil, "").Status)
	verifyStockDTRLookupSelectors(t, api)
	verifyStockDTRDeleteRoutes(t, f, api, stored.Header.Get("ETag"))
}

func verifyStockDTRLookupSelectors(t *testing.T, api environmentReadClient) {
	t.Helper()
	encoded := url.QueryEscape(common.EncodeString(`{"name":"badge","value":"private"}`))
	for _, operation := range []struct {
		path, method string
		body         []byte
	}{
		{"/lookup/shells?assetIds=" + encoded, http.MethodGet, nil},
		{"/lookup/shellsByAssetLink", http.MethodPost, []byte(`[{"name":"badge","value":"private"}]`)},
	} {
		for _, actor := range []string{"viewer", "partner", "outsider"} {
			answer := api.request(t, actor, operation.method, operation.path, operation.body, "")
			require.Equal(t, http.StatusOK, answer.Status, string(answer.Body))
			if actor == "outsider" {
				require.NotContains(t, string(answer.Body), dtrStockWriteID)
			} else {
				require.Contains(t, string(answer.Body), dtrStockWriteID)
			}
		}
	}
}

func verifyStockDTRDeleteRoutes(t *testing.T, f *scopeFixture, api environmentReadClient, linkTag string) {
	t.Helper()
	point := discoveryPointPath(dtrStockWriteID)
	require.Equal(t, http.StatusForbidden, api.request(t, "editor", http.MethodDelete, point, nil, linkTag).Status)
	removed := api.request(t, "deleter", http.MethodDelete, point, nil, linkTag)
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	path := ownedMatchRoute(dtrStockWriteID)
	before := api.request(t, "viewer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	root := readRootDescriptorIdentity(t, f, dtrStockWriteID)
	gone := api.request(t, "deleter", http.MethodDelete, path, nil, before.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, gone.Status, string(gone.Body))
	require.Empty(t, gone.Header.Get("ETag"))
	var count int
	q := dialect.From("descriptor").Select(goqu.COUNT("*")).Where(goqu.C("id").Eq(root.id))
	require.NoError(t, readRow(t, f.db, q, &count))
	require.Zero(t, count)
}
