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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func linkedMetadataFixture(t *testing.T) map[string]any {
	t.Helper()
	var model map[string]any
	payload := strings.NewReplacer("urn:test:", "urn:linked:test:", "ConfidentialChild", "LinkedChild").Replace(rootMetadataFixture)
	require.NoError(t, json.Unmarshal([]byte(payload), &model))
	model["id"], model["idShort"] = linkedSubmodelID, "LinkedModel"
	group := map[string]any{"modelType": "SubmodelElementCollection", "idShort": "PathGroup", "value": []any{
		map[string]any{"modelType": "Property", "idShort": "Member", "valueType": "xs:string", "value": "Visible paths do not carry scalar values"},
	}}
	list := map[string]any{"modelType": "SubmodelElementList", "idShort": "PathSeq", "typeValueListElement": "Property", "valueTypeListElement": "xs:string", "value": []any{
		map[string]any{"modelType": "Property", "valueType": "xs:string", "value": "First"},
		map[string]any{"modelType": "Property", "valueType": "xs:string", "value": "Second"},
	}}
	model["submodelElements"] = append(model["submodelElements"].([]any), group, list)
	return model
}

func seedLinkedMetadata(t *testing.T, f *scopeFixture) {
	t.Helper()
	model, err := jsonization.SubmodelFromJsonable(linkedMetadataFixture(t))
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func linkedMetadataPath(shell, target string) string {
	return "/shells/" + common.EncodeString(shell) + "/submodels/" + common.EncodeString(target) + "/$metadata"
}

func linkedMetadataRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	target := linkedMetadataPath(linkedShellID, linkedSubmodelID)
	rules := []map[string]any{elementReadTestRule("linkedParentFormula", target), elementReadTestRule("linkedTarget", target),
		elementReadTestRule("linkedMaskedParent", target)}
	for _, pair := range []struct{ actor, field string }{{"linkedMetadataShort", "$sm#idShort"}, {"linkedMetadataSemantic", "$sm#semanticId"}, {"linkedMetadataExtra", "$sm#supplementalSemanticIds[]"}} {
		rules = append(rules, elementReadTestRule(pair.actor, parent), elementReadTestRule(pair.actor, target, pair.field))
	}
	falseTarget := elementReadTestRule("linkedTargetFormula", target)
	falseTarget["FORMULA"] = map[string]any{"$and": []any{falseTarget["FORMULA"], queryFieldEquals("$sm#idShort", "NoSuchName")}}
	return append(rules, falseTarget)
}

func verifyLinkedMetadataResponse(t *testing.T, api environmentReadClient, actor, hidden string) string {
	t.Helper()
	path := linkedMetadataPath(linkedShellID, linkedSubmodelID)
	response := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	expected := linkedMetadataFixture(t)
	delete(expected, "submodelElements")
	delete(expected, hidden)
	encoded, err := json.Marshal(expected)
	require.NoError(t, err)
	require.JSONEq(t, string(encoded), string(response.Body))
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, match := range []string{tag, "*"} {
		conditional := api.request(t, actor, http.MethodGet, path, nil, match)
		require.Equal(t, http.StatusNotModified, conditional.Status, string(conditional.Body))
		require.Empty(t, conditional.Body)
		require.Equal(t, tag, conditional.Header.Get("ETag"))
	}
	return tag
}

func verifyLinkedMetadataIfMatch(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	tag := api.request(t, "linkedAll", http.MethodGet, path, nil, "").Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, tc := range []struct {
		actor, match string
		status       int
	}{
		{"linkedAll", tag, http.StatusOK}, {"linkedAll", `"stale"`, http.StatusPreconditionFailed},
		{"linkedMetadataShort", tag, http.StatusPreconditionFailed}, {"linkedNeither", "*", http.StatusForbidden},
	} {
		token := api.issue(tc.actor, "environment-read", time.Now().Add(time.Hour))
		reply := testenv.DoHTTP(t, http.MethodGet, api.base+path, nil, map[string]string{"Authorization": "Bearer " + token, "If-Match": tc.match})
		require.Equal(t, tc.status, reply.Status, string(reply.Body))
	}
}

func verifyLinkedMetadata(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	path := linkedMetadataPath(linkedShellID, linkedSubmodelID)
	for _, api := range clients {
		verifyLinkedMetadataIfMatch(t, api, path)
		for _, tc := range []struct{ actor, hidden string }{
			{"linkedAll", ""}, {"linkedMaskedParent", ""}, {"linkedMetadataShort", "idShort"}, {"linkedMetadataSemantic", "semanticId"}, {"linkedMetadataExtra", "supplementalSemanticIds"},
		} {
			verifyLinkedMetadataResponse(t, api, tc.actor, tc.hidden)
		}
		for _, tc := range []struct {
			actor, path, detail string
			status              int
		}{
			{"linkedParent", path, "", 403}, {"linkedTarget", path, "", 403}, {"linkedNeither", path, "", 403},
			{"linkedParentFormula", path, "AASREPO-GETAASBYID-AASNOTFOUND", 404}, {"linkedTargetFormula", path, linkedSubmodelID, 404},
			{"linkedAll", linkedMetadataPath(linkedShellID, linkedOtherID), "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND", 404},
			{"linkedAll", linkedMetadataPath(linkedShellID, linkedMissingID), linkedMissingID, 404},
			{"linkedAll", linkedMetadataPath("urn:missing:shell", linkedSubmodelID), "AASREPO-GETAASBYID-AASNOTFOUND", 404},
		} {
			checkLinkedReferenceStage(t, api, tc.actor, tc.path, tc.status, tc.detail)
		}
	}
}

// A physical link acquires inheritance only after a same-scope approval.
func verifyLinkedApproval(t *testing.T, home, other *sql.DB, target, shell string, clients ...environmentReadClient) {
	t.Helper()
	path := linkedMetadataPath(linkedShellID, linkedSubmodelID)
	if other != nil {
		shellFixtureApproval(t, other, target, shell, true)
		for _, api := range clients {
			checkLinkedReferenceStage(t, api, "linkedNeither", path, http.StatusNotFound, linkedSubmodelID)
		}
		shellFixtureApproval(t, other, target, shell, false)
	}
	shellFixtureApproval(t, home, target, shell, true)
	for _, api := range clients {
		verifyLinkedMetadataResponse(t, api, "linkedNeither", "")
	}
	shellFixtureApproval(t, home, target, shell, false)
	for _, api := range clients {
		checkLinkedReferenceStage(t, api, "linkedNeither", path, http.StatusNotFound, linkedSubmodelID)
	}
}

func verifyLinkedMetadataProjection(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	role := f.service(t, f.protected, "alpha")
	var fixed, proof, project bool
	priv := func(function string) any {
		return goqu.Func("has_function_privilege", "basyx_enforcement."+function, "EXECUTE")
	}
	require.NoError(t, readRow(t, role, dialect.Select(priv("read_linked_submodel_metadata()"), priv("linked_submodel_access(jsonb,text)"), priv("submodel_metadata_fields(bigint,jsonb[],jsonb)")), &fixed, &proof, &project))
	require.True(t, fixed)
	require.False(t, proof)
	require.False(t, project)

	for _, tc := range []struct {
		path, function, actor string
		found                 bool
	}{
		{linkedMetadataPath(linkedShellID, linkedSubmodelID), "read_linked_submodel_metadata", "linkedMetadataShort", true},
		{linkedReferencePath(linkedShellID, linkedSubmodelID), "read_linked_submodel_metadata", "linkedAll", false},
		{linkedMetadataPath(linkedShellID, linkedSubmodelID), "read_linked_submodel_reference", "linkedAll", false},
		{"/submodels/" + common.EncodeString(linkedSubmodelID) + "/$metadata", "read_linked_submodel_metadata", "linkedAll", false},
	} {
		tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": tc.path, "identifier": linkedSubmodelID, "shellIdentifier": linkedShellID,
			"elementPath": "", "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}})
		query := dialect.From(goqu.Func("basyx_enforcement." + tc.function)).Select("disposition")
		if tc.found {
			query = query.Select("metadata")
		}
		q, args, err := query.ToSQL()
		require.NoError(t, err)
		var raw []byte
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(&raw)
		if tc.found {
			require.NoError(t, err)
			require.NotContains(t, string(raw), "LinkedModel")
			require.NotContains(t, string(raw), "LinkedChild")
			require.Contains(t, string(raw), "Root description")
		} else {
			require.ErrorIs(t, err, sql.ErrNoRows)
		}
		require.NoError(t, tx.Rollback())
	}
}
