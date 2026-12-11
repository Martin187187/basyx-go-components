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

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func linkedFullPath(shell, target string) string {
	return strings.TrimSuffix(linkedValuePath(shell, target), "/$value")
}

func linkedFullRules() []map[string]any {
	parent := "/shells/" + common.EncodeString(linkedShellID)
	path := linkedFullPath(linkedShellID, linkedValueID)
	denied := elementReadTestRule("linkedFullRow", path)
	denied["FORMULA"] = map[string]any{"$and": []any{denied["FORMULA"], queryFieldEquals("$sm#idShort", "absent")}}
	return []map[string]any{
		elementReadTestRule("linkedFullRow", parent), denied, elementReadTestRule("linkedFullTargetOnly", path),
		elementReadTestRule("linkedMaskedParent", path), elementReadTestRule("linkedParentFormula", path),
		elementReadTestRule("linkedFullMask", parent), elementReadTestRule("linkedFullMask", path, "$sm#idShort"),
	}
}

func fullSubmodelFixture(t *testing.T, api environmentReadClient, actor, path string) map[string]any {
	t.Helper()
	response := api.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	for _, validator := range []string{"*", tag} {
		cached := api.request(t, actor, http.MethodGet, path, nil, validator)
		require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
		require.Equal(t, tag, cached.Header.Get("ETag"))
		require.Empty(t, cached.Body)
	}
	var document map[string]any
	require.NoError(t, json.Unmarshal(response.Body, &document))
	require.Equal(t, "Submodel", document["modelType"])
	return document
}

func verifyLinkedFullReads(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	path := linkedFullPath(linkedShellID, linkedValueID)
	for _, api := range clients {
		full := fullSubmodelFixture(t, api, "linkedAll", path)
		require.Equal(t, linkedValueID, full["id"])
		require.Equal(t, full, fullSubmodelFixture(t, api, "linkedMaskedParent", path))
		require.Contains(t, full, "idShort")
		masked := fullSubmodelFixture(t, api, "linkedFullMask", path)
		require.NotContains(t, masked, "idShort")
		require.Equal(t, full["submodelElements"], masked["submodelElements"])
		require.Len(t, full["submodelElements"], 3)
		core := fullSubmodelFixture(t, api, "linkedAll", path+"?level=core")
		require.Len(t, core["submodelElements"], 3)
		require.NotEqual(t, full, core)
		withBlob := fullSubmodelFixture(t, api, "linkedAll", path+"?extent=withBlobValue")
		require.Len(t, withBlob["submodelElements"], 3)
		fullDocument, err := json.Marshal(full)
		require.NoError(t, err)
		withBlobDocument, err := json.Marshal(withBlob)
		require.NoError(t, err)
		require.NotContains(t, string(fullDocument), "c2FtcGxl")
		require.Contains(t, string(withBlobDocument), "c2FtcGxl")
		empty := fullSubmodelFixture(t, api, "linkedAll", linkedFullPath(linkedShellID, linkedEmptyPathID))
		require.NotContains(t, empty, "submodelElements")
		for _, c := range []struct {
			actor, path, detail string
			status              int
		}{
			{"linkedNeither", path, "", 403},
			{"linkedFullTargetOnly", path, "", 403},
			{"linkedParentFormula", path, "AASREPO-GETAASBYID-AASNOTFOUND", 404},
			{"linkedFullRow", path, "GetSubmodelByID", 404},
			{"linkedAll", linkedFullPath(linkedShellID, linkedMissingID), "GetSubmodelByID", 404},
			{"linkedAll", linkedFullPath(linkedShellID, linkedOtherID) + "?extent=bad", "AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND", 404},
			{"linkedAll", path + "?level=bad&extent=bad", "InvalidLevelParameter", 400},
			{"linkedAll", path + "?extent=bad", "InvalidExtentParameter", 400},
		} {
			checkLinkedReferenceStage(t, api, c.actor, c.path, c.status, c.detail)
		}
	}
}
