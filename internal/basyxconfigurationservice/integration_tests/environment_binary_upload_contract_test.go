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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestStockEnvironmentCanonicalFileUpload(t *testing.T) {
	t.Parallel()
	policy, err := os.ReadFile("../../aasenvironment/security_tests/security_env/access-rules.json")
	require.NoError(t, err)
	dir := t.TempDir()
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-file-upload"}})
	require.NoError(t, err)
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=4", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", policy)}
	token := func(role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "environment-file-upload", "sub": role, "role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, guarded := newFixture(t), newFixture(t)
	legacyEnv := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	urls := []string{startPolicyService(t, processBinary(t, "aasenvironmentservice"), legacyEnv),
		startStockProtectedProcess(t, guarded, "aasenvironmentservice", "environment-file-upload", policy, env, true)}
	contents := map[string]string{
		"/public.txt": strings.Repeat("ordinary attachment bytes ", 24000),
		"/secret.txt": "second attachment bytes",
		"/other.txt":  "independent owner's attachment bytes",
	}
	archive := buildSerializationFilePackage(t, contents)
	left := verifyEnvironmentFileUpload(t, legacy, urls[0], archive, contents["/public.txt"], token)
	right := verifyEnvironmentFileUpload(t, guarded, urls[1], archive, contents["/public.txt"], token)
	require.JSONEq(t, string(left), string(right))
}

func verifyEnvironmentFileUpload(t *testing.T, f *scopeFixture, endpoint string, archive []byte, expected string, token func(string) string) []byte {
	t.Helper()
	submit := func(role string, expectedStatus int) testenv.HTTPResult {
		payload, media := aasxPackageMultipart(t, archive, "ordinary-files.aasx")
		r := testenv.DoHTTP(t, http.MethodPost, endpoint+"/upload", payload, map[string]string{
			"Authorization": token(role), "Content-Type": media,
		})
		require.Equal(t, expectedStatus, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("ETag"))
		return r
	}
	tables := []string{"submodel", "file_element", "binary_content", "file_binary_reference", "pg_largeobject_metadata", "resource_revision"}
	initial := make([]int, len(tables))
	for i, table := range tables {
		initial[i] = rowCount(t, f.db, table)
	}
	submit("editor", http.StatusForbidden)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "environment_file_upload_abort"))
	submit("viewer", http.StatusInternalServerError)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "environment_file_upload_allow"))
	for i, table := range tables {
		require.Equal(t, initial[i], rowCount(t, f.db, table), table)
	}
	uploaded := submit("viewer", http.StatusOK)
	require.Equal(t, initial[0]+2, rowCount(t, f.db, "submodel"))
	require.Equal(t, initial[3]+3, rowCount(t, f.db, "file_binary_reference"))
	require.Equal(t, initial[4]+3, rowCount(t, f.db, "pg_largeobject_metadata"))
	part := endpoint + "/submodels/" + common.EncodeString("urn:export:sm") + "/submodel-elements/PublicFile/attachment"
	read := testenv.DoHTTP(t, http.MethodGet, part, nil, map[string]string{"Authorization": token("admin")})
	require.Equal(t, http.StatusOK, read.Status)
	require.Equal(t, "text/plain", read.Header.Get("Content-Type"))
	require.Equal(t, expected, string(read.Body))
	return uploaded.Body
}
