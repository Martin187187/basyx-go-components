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
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestStockEnvironmentCanonicalUpload(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../aasenvironment/security_tests/security_env/access-rules.json")
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-upload"}})
	require.NoError(t, err)
	directory := t.TempDir()
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=4", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, directory, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, directory, "policy.json", raw)}
	token := func(role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "environment-upload", "sub": role,
			"role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, candidate := newFixture(t), newFixture(t)
	old := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	urls := [2]string{startPolicyService(t, processBinary(t, "aasenvironmentservice"), old),
		startStockProtectedProcess(t, candidate, "aasenvironmentservice", "stock-environment-upload", raw, env, true)}
	baseline := verifyCanonicalEnvironmentUpload(t, legacy, urls[0], token)
	protected := verifyCanonicalEnvironmentUpload(t, candidate, urls[1], token)
	require.JSONEq(t, string(baseline), string(protected))
}

func verifyCanonicalEnvironmentUpload(t *testing.T, f *scopeFixture, endpoint string, token func(string) string) []byte {
	t.Helper()
	send := func(role, body string, status int) testenv.HTTPResult {
		r := submitCanonicalEnvironment(t, endpoint, token(role), body)
		require.Equal(t, status, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("ETag"))
		return r
	}
	counts := make(map[string]int, 3)
	for _, table := range []string{"concept_description", "submodel", "aas"} {
		counts[table] = rowCount(t, f.db, table)
	}
	send("editor", canonicalUploadDocument, http.StatusForbidden)
	require.Zero(t, rowCount(t, f.db, "resource_revision"))
	created := send("viewer", canonicalUploadDocument, http.StatusOK)
	require.Contains(t, string(created.Body), `"assetAdministrationShellCount":1`)
	revisions := rowCount(t, f.db, "resource_revision")
	require.Equal(t, 3, revisions)
	send("viewer", deniedMixedEnvironment, http.StatusForbidden)
	require.Equal(t, revisions, rowCount(t, f.db, "resource_revision"))
	for table, before := range counts {
		require.Equal(t, before+1, rowCount(t, f.db, table), table)
	}
	send("editor", canonicalUploadDocument, http.StatusOK)
	require.Zero(t, rowCount(t, f.db, "pg_largeobject_metadata"))
	return created.Body
}

func submitCanonicalEnvironment(t *testing.T, endpoint, authorization, body string) testenv.HTTPResult {
	t.Helper()
	return submitEnvironmentMultipart(t, endpoint+"/upload", authorization, body)
}

func submitEnvironmentMultipart(t *testing.T, endpoint, authorization, body string) testenv.HTTPResult {
	t.Helper()
	var payload bytes.Buffer
	file := multipart.NewWriter(&payload)
	header := textproto.MIMEHeader{"Content-Disposition": {`form-data; name="file"; filename="mixed.json"`}, "Content-Type": {"application/json"}}
	part, err := file.CreatePart(header)
	require.NoError(t, err)
	_, err = part.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	return testenv.DoHTTP(t, http.MethodPost, endpoint, payload.Bytes(),
		map[string]string{"Authorization": authorization, "Content-Type": file.FormDataContentType()})
}

const canonicalUploadDocument = `{
  "conceptDescriptions":[{"modelType":"ConceptDescription","id":"urn:upload:cd","idShort":"Concept"}],
  "submodels":[{"modelType":"Submodel","id":"urn:upload:sm","idShort":"Model","submodelElements":[
    {"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"one"}]}],
  "assetAdministrationShells":[{"modelType":"AssetAdministrationShell","id":"urn:upload:aas","idShort":"Shell",
    "assetInformation":{"assetKind":"Instance","globalAssetId":"urn:upload:asset"},
    "submodels":[{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:upload:sm"}]}]}]
}`

const deniedMixedEnvironment = `{
  "conceptDescriptions":[{"modelType":"ConceptDescription","id":"urn:upload:rollback-cd","idShort":"Concept"}],
  "submodels":[{"modelType":"Submodel","id":"urn:upload:rollback-sm","idShort":"Model"}],
  "assetAdministrationShells":[{"modelType":"AssetAdministrationShell","id":"urn:upload:aas","idShort":"Shell",
    "assetInformation":{"assetKind":"Instance","globalAssetId":"urn:upload:asset"}}]
}`
