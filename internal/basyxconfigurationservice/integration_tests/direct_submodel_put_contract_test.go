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
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func directSubmodelPutRules() []any {
	const path = "/submodels/*"
	var rules []any
	for _, spec := range []struct{ actor, right, idShort string }{
		{"reader", "READ", ""}, {"creator", "CREATE", ""}, {"editor", "UPDATE", ""},
		{"move", "UPDATE", "Before"}, {"move", "UPDATE", "After"},
		{"oldStateOnly", "UPDATE", "Before"}, {"newStateOnly", "UPDATE", "After"},
	} {
		rule := elementReadTestRule(spec.actor, path)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{spec.right}
		if spec.idShort != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#idShort", spec.idShort)}}
		}
		rules = append(rules, rule)
	}
	return rules
}

func TestProtectedDirectSubmodelPut(t *testing.T) {
	t.Parallel()
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "submodelrepositoryservice", directSubmodelPutRules())
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			id := "urn:fixture:direct-submodel-put:" + mount.name
			path := "/submodels/" + common.EncodeString(id)
			before := verifyDirectSubmodelPutCreation(t, f, home, issuer, mount.api, id, path)
			verifyDirectSubmodelPutReplacement(t, f, mount.api, id, path, before)
			verifyFullSubmodelPatch(t, mount.api, id, path)
		})
	}
}

func verifyFullSubmodelPatch(t *testing.T, api environmentReadClient, id, path string) {
	t.Helper()
	const operation = "editor"
	raw, err := json.Marshal(map[string]string{"id": id, "modelType": "Submodel", "category": "Edited"})
	require.NoError(t, err)
	headers := map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + api.issue(operation, "environment-read", time.Now().Add(time.Hour)),
		"If-Match":      "*"}
	response := testenv.DoHTTP(t, http.MethodPatch, api.base+path, raw, headers)
	require.Equal(t, http.StatusNoContent, response.Status, string(response.Body))
	require.NotEmpty(t, response.Header.Get("ETag"))
}
func verifyDirectSubmodelPutCreation(t *testing.T, f *scopeFixture, home *sql.DB, issuer string, api environmentReadClient,
	id, path string,
) map[string]any {
	t.Helper()
	graph := map[string]any{"id": id, "idShort": "Before", "modelType": "Submodel", "kind": "Instance",
		"submodelElements": []any{
			putGraphProperty("Reading", "old"),
			map[string]any{"idShort": "Group", "modelType": "SubmodelElementCollection",
				"value": []any{putGraphProperty("Nested", "retained")}},
		}}
	denied := directSubmodelPutRequest(t, api, "editor", path, graph, "*", false)
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	stale := directSubmodelPutRequest(t, api, "creator", path, graph, "*", false)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	created := directSubmodelPutRequest(t, api, "creator", path, graph, "", true)
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.Equal(t, api.base+path, created.Header.Get("Location"))
	require.Empty(t, created.Header.Get("ETag"))
	var stored map[string]any
	require.NoError(t, json.Unmarshal(created.Body, &stored))
	require.Equal(t, graph["submodelElements"], stored["submodelElements"])
	authority := linkedResourceGrant(t, f, rebac.TypeSubmodel, id, issuer, "creator")
	owners := mustGrants(t, home, rebac.ResourceKey(rebac.TypeSubmodel, authority.ObjectUUID))
	require.Len(t, owners, 1)
	require.Equal(t, rebac.RelationOwner, owners[0].Relation)
	require.Equal(t, authority.SubjectKey, owners[0].SubjectKey)
	return stored
}

func verifyDirectSubmodelPutReplacement(t *testing.T, f *scopeFixture, api environmentReadClient, id, path string, before map[string]any) {
	t.Helper()
	initial := readDirectSubmodelPut(t, api, path)
	owned := directSubmodelPutRows(t, f, id)
	unchanged := directSubmodelPutRequest(t, api, "editor", path, before, initial, false)
	require.Equal(t, http.StatusNoContent, unchanged.Status, string(unchanged.Body))
	require.Empty(t, unchanged.Header.Get("ETag"))
	require.Equal(t, initial, readDirectSubmodelPut(t, api, path))
	require.Equal(t, owned, directSubmodelPutRows(t, f, id))
	after := map[string]any{}
	for name, value := range before {
		after[name] = value
	}
	original := before["submodelElements"].([]any)
	after["idShort"] = "After"
	after["submodelElements"] = []any{original[1], putGraphProperty("Reading", "new")}
	for _, actor := range []string{"oldStateOnly", "newStateOnly"} {
		denied := directSubmodelPutRequest(t, api, actor, path, after, initial, false)
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	}
	require.Equal(t, owned, directSubmodelPutRows(t, f, id))
	written := directSubmodelPutRequest(t, api, "move", path, after, initial, false)
	require.Equal(t, http.StatusNoContent, written.Status, string(written.Body))
	require.Empty(t, written.Header.Get("ETag"))
	require.NotEqual(t, initial, readDirectSubmodelPut(t, api, path))
	now := directSubmodelPutRows(t, f, id)
	require.Equal(t, owned["Group"], now["Group"])
	require.Equal(t, owned["Group.Nested"], now["Group.Nested"])
	require.Equal(t, owned["Reading"], now["Reading"])
	require.Equal(t, map[string]int{"Group": 0, "Reading": 1}, propertyAppendPositions(t, f, id))

	after["submodelElements"] = []any{original[1]}
	rejected := directSubmodelPutRequest(t, api, "editor", path, after, "", false)
	require.Equal(t, http.StatusServiceUnavailable, rejected.Status, string(rejected.Body))
	require.Equal(t, now, directSubmodelPutRows(t, f, id))
}

func putGraphProperty(name, value string) map[string]any {
	return map[string]any{"modelType": "Property", "valueType": "xs:string", "idShort": name, "value": value}
}

func directSubmodelPutRequest(t *testing.T, api environmentReadClient, actor, path string,
	doc map[string]any, match string, none bool,
) testenv.HTTPResult {
	t.Helper()
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	if none {
		headers["If-None-Match"] = "*"
	}
	return testenv.DoHTTP(t, http.MethodPut, api.base+path, body, headers)
}

func readDirectSubmodelPut(t *testing.T, api environmentReadClient, path string) string {
	t.Helper()
	observed := api.request(t, "reader", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	tag := observed.Header.Get("ETag")
	require.NotEmpty(t, tag)
	return tag
}

func directSubmodelPutRows(t *testing.T, f *scopeFixture, id string) map[string]int64 {
	t.Helper()
	q := dialect.From(goqu.T("submodel_element").As("e")).Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("s.id").Eq(goqu.I("e.submodel_id")))).
		Select(goqu.Func("jsonb_object_agg", goqu.I("e.idshort_path"), goqu.I("e.id"))).
		Where(goqu.I("s.submodel_identifier").Eq(id))
	var raw []byte
	require.NoError(t, readRow(t, f.db, q, &raw))
	identities := map[string]int64{}
	require.NoError(t, json.Unmarshal(raw, &identities))
	return identities
}
