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
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const typedSerializationPolicy = `{"AllAccessPermissionRules":{"rules":[
  {"OBJECTS":[{"ROUTE":"/upload"}],"ACL":{"ATTRIBUTES":[{"CLAIM":"role"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"seed"}]}},
  {"OBJECTS":[{"IDENTIFIABLE":"$aas(\"urn:export:shell\")"},{"IDENTIFIABLE":"$cd(\"urn:export:visible\")"}],"ACL":{"ATTRIBUTES":[{"CLAIM":"role"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"viewer"}]}},
  {"OBJECTS":[{"IDENTIFIABLE":"$sm(\"urn:export:sm\")"}],"ACL":{"ATTRIBUTES":[{"CLAIM":"role"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"viewer"}]},"FILTER":{"FRAGMENT":"$sme.HiddenReading#value","CONDITION":{"$boolean":false}}}
]}}`

const serializationEnvironment = `{
  "conceptDescriptions":[{"modelType":"ConceptDescription","id":"urn:export:visible","idShort":"VisibleConcept"},
    {"modelType":"ConceptDescription","id":"urn:export:hidden","idShort":"HiddenConcept"}],
  "submodels":[{"modelType":"Submodel","id":"urn:export:sm","idShort":"Model",
     "semanticId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:export:visible"}]},
     "submodelElements":[{"modelType":"Property","idShort":"HiddenReading","valueType":"xs:string","value":"hide-this-value",
       "valueId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:export:hidden"}]}}]},
    {"modelType":"Submodel","id":"urn:export:unreadable","idShort":"UnreadableModel"}],
  "assetAdministrationShells":[{"modelType":"AssetAdministrationShell","id":"urn:export:shell","idShort":"Shell",
    "assetInformation":{"assetKind":"Instance","globalAssetId":"urn:export:asset"}}]
}`

func TestSerializationUsesOriginalPolicyAndIndependentCompanions(t *testing.T) {
	t.Parallel()
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-serialization"}})
	require.NoError(t, err)
	directory := t.TempDir()
	policy := []byte(typedSerializationPolicy)
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=4", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, directory, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, directory, "policy.json", policy)}
	token := func(role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "environment-serialization", "sub": role, "role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, candidate := newFixture(t), newFixture(t)
	old := startSerializationSeed(t, legacy, env, token("seed"))
	t.Run("seed before cutover", func(t *testing.T) {
		_ = startSerializationSeed(t, candidate, env, token("seed"))
	})
	current := startStockProtectedProcess(t, candidate, "aasenvironmentservice", "environment-serialization", policy, env, false)
	left := verifySerializationSelection(t, old, token("viewer"), token("seed"))
	right := verifySerializationSelection(t, current, token("viewer"), token("seed"))
	require.JSONEq(t, string(left), string(right))
}

func startSerializationSeed(t *testing.T, fixture *scopeFixture, env []string, token string) string {
	t.Helper()
	old := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+fixture.url.String())
	endpoint := startPolicyService(t, processBinary(t, "aasenvironmentservice"), old)
	response := submitEnvironmentMultipart(t, endpoint+"/upload", token, serializationEnvironment)
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	return endpoint
}

func verifySerializationSelection(t *testing.T, endpoint, viewer, denied string) []byte {
	t.Helper()
	selectIDs := endpoint + "/serialization?aasIds=" + common.EncodeString("urn:export:shell") + "&submodelIds=" + common.EncodeString("urn:export:sm")
	headers := map[string]string{"Authorization": viewer, "Accept": "application/json"}
	result := testenv.DoHTTP(t, http.MethodGet, selectIDs, nil, headers)
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	require.Empty(t, result.Header.Get("ETag"))
	require.Contains(t, string(result.Body), "VisibleConcept")
	require.NotContains(t, string(result.Body), "HiddenConcept")
	require.NotContains(t, string(result.Body), "hide-this-value")
	headers["Range"] = "bytes=0-63"
	ranged := testenv.DoHTTP(t, http.MethodGet, selectIDs, nil, headers)
	require.Equal(t, http.StatusOK, ranged.Status)
	require.JSONEq(t, string(result.Body), string(ranged.Body))
	hidden := testenv.DoHTTP(t, http.MethodGet, selectIDs+"&submodelIds="+common.EncodeString("urn:export:unreadable"), nil, headers)
	require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
	require.NotContains(t, string(hidden.Body), "VisibleConcept")
	headers["Authorization"] = denied
	dr := testenv.DoHTTP(t, http.MethodGet, selectIDs, nil, headers)
	require.Equal(t, http.StatusForbidden, dr.Status, string(dr.Body))
	return result.Body
}
