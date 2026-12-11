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
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	aasx "github.com/aas-core-works/aas-package3-golang/v2"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const serializationFileEnvironment = `{
  "submodels":[{"modelType":"Submodel","id":"urn:export:sm","idShort":"Files",
    "submodelElements":[{"modelType":"File","idShort":"PublicFile","value":"/public.txt","contentType":"text/plain"},
      {"modelType":"File","idShort":"SecretFile","value":"/secret.txt","contentType":"text/plain"}]},
    {"modelType":"Submodel","id":"urn:export:unreadable","idShort":"OtherOwner","submodelElements":[
      {"modelType":"File","idShort":"OtherFile","value":"/other.txt","contentType":"text/plain"}]}]
}`

func TestSerializationPackagesOnlyVisibleAttachments(t *testing.T) {
	t.Parallel()
	policy := []byte(strings.ReplaceAll(typedSerializationPolicy, "$sme.HiddenReading", "$sme.SecretFile"))
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "serialization-files"}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=4", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", policy)}
	token := func(role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "serialization-files", "sub": role, "role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, guarded := newFixture(t), newFixture(t)
	contents := map[string]string{
		"/public.txt": strings.Repeat("public attachment bytes ", 24000),
		"/secret.txt": "masked attachment bytes",
		"/other.txt":  "unreadable owner's attachment bytes",
	}
	upload := buildSerializationFilePackage(t, contents)
	baseline := seedSerializationFilePackage(t, legacy, env, token("seed"), upload)
	t.Run("seed before cutover", func(t *testing.T) {
		seedSerializationFilePackage(t, guarded, env, token("seed"), upload)
	})
	current := startStockProtectedProcess(t, guarded, "aasenvironmentservice", "serialization-files", policy, env, false)
	for _, service := range []struct{ name, endpoint string }{{"legacy", baseline}, {"guarded", current}} {
		t.Run(service.name, func(t *testing.T) {
			verifySerializationFilePackage(t, service.endpoint, token("viewer"), contents)
		})
	}
}

func buildSerializationFilePackage(t *testing.T, contents map[string]string) []byte {
	t.Helper()
	var output bytes.Buffer
	pkg, err := aasx.NewPackaging().CreateWriter(&output)
	require.NoError(t, err)
	spec, err := pkg.PutPartFromStream(&url.URL{Path: "/aasx/environment.json"}, "application/json", strings.NewReader(serializationFileEnvironment))
	require.NoError(t, err)
	require.NoError(t, pkg.MakeSpec(spec))
	for target, content := range contents {
		part, putErr := pkg.PutPartFromStream(&url.URL{Path: target}, "text/plain", strings.NewReader(content))
		require.NoError(t, putErr)
		require.NoError(t, pkg.RelateSupplementaryToSpec(part, spec))
	}
	require.NoError(t, pkg.Close())
	return output.Bytes()
}

func seedSerializationFilePackage(t *testing.T, f *scopeFixture, env []string, token string, upload []byte) string {
	t.Helper()
	config := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+f.url.String())
	endpoint := startPolicyService(t, processBinary(t, "aasenvironmentservice"), config)
	body, media := aasxPackageMultipart(t, upload, "serialization-files.aasx")
	r := testenv.DoHTTP(t, http.MethodPost, endpoint+"/upload", body, map[string]string{"Authorization": token, "Content-Type": media})
	require.Equal(t, http.StatusOK, r.Status, string(r.Body))
	return endpoint
}

func verifySerializationFilePackage(t *testing.T, endpoint, viewer string, contents map[string]string) {
	t.Helper()
	target := endpoint + "/serialization?submodelIds=" + common.EncodeString("urn:export:sm")
	for _, format := range []string{"application/aasx+json", "application/aasx+xml"} {
		headers := map[string]string{"Authorization": viewer, "Accept": format}
		r := testenv.DoHTTP(t, http.MethodGet, target, nil, headers)
		require.Equal(t, http.StatusOK, r.Status)
		require.Empty(t, r.Header.Get("ETag"))
		require.Equal(t, []string{contents["/public.txt"]}, readSerializedFileParts(t, r.Body))
		hidden := testenv.DoHTTP(t, http.MethodGet, target+"&submodelIds="+common.EncodeString("urn:export:unreadable"), nil, headers)
		require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
		require.NotContains(t, string(hidden.Body), contents["/other.txt"])
	}
}

func readSerializedFileParts(t *testing.T, payload []byte) []string {
	t.Helper()
	pkg, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	require.NoError(t, err)
	var paths []string
	for _, part := range pkg.File {
		r, openErr := part.Open()
		require.NoError(t, openErr)
		body, readErr := io.ReadAll(r)
		require.NoError(t, readErr)
		require.NoError(t, r.Close())
		require.NotContains(t, string(body), "serializationAttachment")
		if strings.HasSuffix(part.Name, ".txt") {
			paths = append(paths, string(body))
		}
	}
	return paths
}
