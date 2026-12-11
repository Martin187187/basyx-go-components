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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"net/http"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const linkedEmptyPathID = "urn:fixture:linked-empty-paths"

func linkedPathsURL(shell, target string) string {
	return "/shells/" + common.EncodeString(shell) + "/submodels/" + common.EncodeString(target) + "/$path"
}

func linkedPathRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	path := linkedPathsURL(linkedShellID, linkedSubmodelID)
	rules := []map[string]any{
		elementReadTestRule("linkedParentFormula", path), elementReadTestRule("linkedTarget", path),
		elementReadTestRule("linkedMaskedParent", path), elementReadTestRule("linkedClosedPaths", parent),
		elementReadTestRule("linkedClosedPaths", path, "$sme.PathGroup#value", "$sme.PathSeq#value"),
	}
	direct := addressedPathsRoute(linkedSubmodelID, "/$path")
	rules = append(rules, elementReadTestRule("linkedClosedPaths", direct, "$sme.PathGroup#value", "$sme.PathSeq#value"))
	for _, member := range []string{"PathGroup.Member", "PathSeq[0]"} {
		rules = append(rules, elementReadTestRule("linkedClosedPaths", addressedPathsRoute(linkedSubmodelID, "/submodel-elements/"+member)))
	}
	denied := elementReadTestRule("linkedTargetFormula", path)
	denied["FORMULA"] = map[string]any{"$and": []any{denied["FORMULA"], queryFieldEquals("$sm#idShort", "NoSuchName")}}
	return append(rules, denied)
}

func verifyLinkedPathOK(t *testing.T, api environmentReadClient, actor, path string, want []string) string {
	t.Helper()
	response := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	var paths []string
	require.NoError(t, json.Unmarshal(response.Body, &paths))
	require.Equal(t, want, paths)
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, match := range []string{tag, "*"} {
		same := api.request(t, actor, http.MethodGet, path, nil, match)
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Equal(t, tag, same.Header.Get("ETag"))
		require.Empty(t, same.Body)
	}
	return tag
}

func verifyLinkedPathReads(t *testing.T, guarded bool, clients ...environmentReadClient) {
	t.Helper()
	path := linkedPathsURL(linkedShellID, linkedSubmodelID)
	deep := []string{"LinkedChild", "PathGroup", "PathGroup.Member", "PathSeq", "PathSeq[0]", "PathSeq[1]"}
	core := []string{"LinkedChild", "PathGroup", "PathSeq"}
	for _, api := range clients {
		tag := verifyLinkedPathOK(t, api, "linkedAll", path, deep)
		verifyLinkedPathOK(t, api, "linkedAll", path+"?level=deep", deep)
		verifyLinkedPathOK(t, api, "linkedAll", path+"?level=core", core)
		verifyLinkedPathOK(t, api, "linkedMaskedParent", path, deep)
		verifyLinkedPathOK(t, api, "linkedAll", linkedPathsURL(linkedShellID, linkedEmptyPathID), []string{})
		checkLinkedReferenceStage(t, api, "linkedNeither", path, 403, "")
		checkLinkedReferenceStage(t, api, "linkedAll", linkedPathsURL(linkedShellID, linkedOtherID), 404, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
		checkLinkedReferenceStage(t, api, "linkedAll", path+"?level=invalid", 400, "InvalidLevelParameter")
		if guarded {
			verifyLinkedPathOK(t, api, "linkedClosedPaths", path, core)
			verifyLinkedPathIfMatch(t, api, path, tag)
			checkLinkedReferenceStage(t, api, "linkedTarget", path, 404, "AASREPO-GETAASBYID-AASNOTFOUND")
			checkLinkedReferenceStage(t, api, "linkedAll", linkedPathsURL(linkedShellID, linkedOtherID)+"?level=invalid", 404, "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND")
			verifyLinkedPathDenial(t, api, "linkedTargetFormula", path, tag, "GetSubmodelByIDPath")
			verifyLinkedPathDenial(t, api, "linkedAll", linkedPathsURL(linkedShellID, linkedMissingID), tag, "GetSubmodelByIDPath")
			verifyLinkedPathDenial(t, api, "linkedParentFormula", path, tag, "AASREPO-GETAASBYID-AASNOTFOUND")
			verifyLinkedPathDenial(t, api, "linkedAll", linkedPathsURL("urn:missing:shell", linkedSubmodelID), tag, "AASREPO-GETAASBYID-AASNOTFOUND")
		}
	}
}

func verifyLinkedPathDenial(t *testing.T, api environmentReadClient, actor, path, previous, code string) {
	t.Helper()
	for _, tag := range []string{"", "*", previous} {
		got := api.request(t, actor, http.MethodGet, path, nil, tag)
		require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
		require.Contains(t, string(got.Body), code)
		require.Empty(t, got.Header.Get("ETag"))
	}
}

func verifyLinkedPathBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	role := f.service(t, f.protected, "alpha")
	for _, test := range []struct {
		path, level, operation string
		accepted               bool
	}{
		{linkedPathsURL(linkedShellID, linkedSubmodelID), "core", "read_submodel_root_paths", true},
		{linkedPathsURL(linkedShellID, linkedSubmodelID), "deep", "read_submodel_root_paths", true},
		{linkedPathsURL(linkedShellID, linkedSubmodelID), "", "read_submodel_root_paths", false},
		{linkedPathsURL(linkedShellID, linkedSubmodelID), "deep", "read_element_path_page", false},
		{linkedMetadataPath(linkedShellID, linkedSubmodelID), "deep", "read_submodel_root_paths", false},
		{linkedPathsURL(linkedShellID, linkedMissingID), "deep", "read_submodel_root_paths", false},
	} {
		tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"method": "GET", "path": test.path, "scope": "alpha", "identifier": linkedSubmodelID, "shellIdentifier": linkedShellID,
			"elementPath": "", "linkedPathLevel": test.level, "claims": map[string]string{"sub": "linkedAll"}, "subjectKeys": []string{}})
		q, args, err := dialect.From(goqu.Func("basyx_enforcement." + test.operation)).Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		var count int
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(&count)
		require.NoError(t, tx.Rollback())
		if test.accepted {
			require.NoError(t, err)
			require.Equal(t, 1, count)
		} else {
			require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", test.operation, err)
		}
	}
}

func verifyLinkedPathGrants(t *testing.T, home, other *sql.DB, shell, submodel rebac.Grant, clients ...environmentReadClient) {
	t.Helper()
	path := linkedPathsURL(linkedShellID, linkedSubmodelID)
	valuePath := linkedValuePath(linkedShellID, linkedSubmodelID)
	value := map[string]any{"LinkedChild": "element-value", "PathGroup": map[string]any{"Member": "Visible paths do not carry scalar values"}, "PathSeq": []any{"First", "Second"}}
	deep := []string{"LinkedChild", "PathGroup", "PathGroup.Member", "PathSeq", "PathSeq[0]", "PathSeq[1]"}
	for _, scope := range []*sql.DB{other, home} {
		shellFixtureApproval(t, scope, submodel.ObjectUUID, shell.ObjectUUID, true)
		for _, api := range clients {
			if scope == home {
				verifyLinkedPathOK(t, api, "linkedNeither", path, deep)
				verifyLinkedValueOK(t, api, "linkedNeither", valuePath, value)
			} else {
				checkLinkedReferenceStage(t, api, "linkedNeither", path, 404, "GetSubmodelByIDPath")
				checkLinkedReferenceStage(t, api, "linkedNeither", valuePath, 404, "GetSubmodelByIDValueOnly")
			}
		}
		shellFixtureApproval(t, scope, submodel.ObjectUUID, shell.ObjectUUID, false)
		for _, api := range clients {
			checkLinkedReferenceStage(t, api, "linkedNeither", path, 404, "GetSubmodelByIDPath")
			checkLinkedReferenceStage(t, api, "linkedNeither", valuePath, 404, "GetSubmodelByIDValueOnly")
		}
	}
}

func verifyLinkedPathIfMatch(t *testing.T, api environmentReadClient, path, previous string) {
	t.Helper()
	for _, c := range []struct {
		actor, tag string
		status     int
	}{
		{"linkedAll", previous, 200}, {"linkedAll", `"stale"`, 412}, {"linkedTargetFormula", "*", 404},
	} {
		token := api.issue(c.actor, "environment-read", time.Now().Add(time.Hour))
		resp := testenv.DoHTTP(t, http.MethodGet, api.base+path, nil, map[string]string{"Authorization": "Bearer " + token, "If-Match": c.tag})
		require.Equal(t, c.status, resp.Status, string(resp.Body))
		if c.status == http.StatusNotFound {
			require.Empty(t, resp.Header.Get("ETag"))
		}
	}
}

func verifyLinkedDirectPathAliases(t *testing.T, api environmentReadClient) {
	t.Helper()
	core := []string{"LinkedChild", "PathGroup", "PathSeq"}
	verifyLinkedPathOK(t, api, "linkedClosedPaths", linkedPathsURL(linkedShellID, linkedSubmodelID), core)
	verifyLinkedPathOK(t, api, "linkedClosedPaths", addressedPathsRoute(linkedSubmodelID, "/$path"), core)
	for _, c := range []struct{ name, value string }{{"PathGroup.Member", "Visible paths do not carry scalar values"}, {"PathSeq[0]", "First"}} {
		path := addressedPathsRoute(linkedSubmodelID, "/submodel-elements/"+c.name)
		got := api.request(t, "linkedClosedPaths", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		var property struct{ ModelType, Value string }
		require.NoError(t, json.Unmarshal(got.Body, &property))
		require.Equal(t, "Property", property.ModelType)
		require.Equal(t, c.value, property.Value)
	}
}
