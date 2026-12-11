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
	"strconv"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const archivedMotorAASX = "../../aasenvironment/integration_tests/testdata/IESEDriveMotorDM3000.aasx"

func TestStockEnvironmentArchivedMotorPackage(t *testing.T) {
	t.Parallel()
	policy, err := os.ReadFile("../../aasenvironment/security_tests/security_env/access-rules.json")
	require.NoError(t, err)
	archive, err := os.ReadFile(archivedMotorAASX)
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-motor"}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=4", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"GENERAL_UPLOADMAXSIZEBYTES=" + strconv.Itoa(len(archive)+4096),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", policy)}
	token := func(role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "environment-motor", "sub": role, "role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, candidate := newFixture(t), newFixture(t)
	old := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	urls := []string{startPolicyService(t, processBinary(t, "aasenvironmentservice"), old),
		startStockProtectedProcess(t, candidate, "aasenvironmentservice", "environment-motor", policy, env, true)}
	left := exerciseArchivedMotorPackage(t, legacy, urls[0], archive, token)
	right := exerciseArchivedMotorPackage(t, candidate, urls[1], archive, token)
	require.JSONEq(t, string(left), string(right))
}

func exerciseArchivedMotorPackage(t *testing.T, f *scopeFixture, endpoint string, archive []byte, token func(string) string) []byte {
	t.Helper()
	send := func(role, route string, status int) testenv.HTTPResult {
		payload, media := aasxPackageMultipart(t, archive, "IESEDriveMotorDM3000.aasx")
		result := testenv.DoHTTP(t, http.MethodPost, endpoint+route, payload, map[string]string{
			"Authorization": token(role), "Content-Type": media,
		})
		require.Equal(t, status, result.Status, string(result.Body))
		require.Empty(t, result.Header.Get("ETag"))
		return result
	}
	initial := archivedMotorRowCounts(t, f)
	send("editor", "/upload", http.StatusForbidden)
	slash := testenv.DoHTTP(t, http.MethodPost, endpoint+"/upload/", nil, map[string]string{
		"Authorization": token("editor"), "Content-Type": "multipart/form-data; boundary=fixture-boundary",
	})
	require.Equal(t, http.StatusNotFound, slash.Status, string(slash.Body))
	require.Empty(t, slash.Header.Get("ETag"))
	require.Equal(t, initial, archivedMotorRowCounts(t, f))
	created := send("viewer", "/upload", http.StatusOK)
	part := endpoint + "/shells/" + common.EncodeString("urn:fraunhofer:iese:dte:aas:drivemotor-dm3000:001") + "/asset-information/thumbnail"
	thumbnail := testenv.DoHTTP(t, http.MethodGet, part, nil, map[string]string{"Authorization": token("admin")})
	require.Equal(t, http.StatusOK, thumbnail.Status)
	require.Equal(t, "image/png", thumbnail.Header.Get("Content-Type"))
	require.NotEmpty(t, thumbnail.Body)
	committed := archivedMotorRowCounts(t, f)
	for table, added := range map[string]int{"aas": 1, "submodel": 5, "concept_description": 84,
		"file_binary_reference": 8, "thumbnail_binary_reference": 1, "pg_largeobject_metadata": 7} {
		require.Equal(t, initial[table]+added, committed[table], table)
	}
	send("viewer", "/upload", http.StatusForbidden)
	require.Equal(t, committed, archivedMotorRowCounts(t, f))
	return created.Body
}

func archivedMotorRowCounts(t *testing.T, f *scopeFixture) map[string]int {
	t.Helper()
	state := make(map[string]int)
	for _, table := range []string{"aas", "submodel", "concept_description", "file_binary_reference",
		"thumbnail_binary_reference", "pg_largeobject_metadata", "resource_revision"} {
		state[table] = rowCount(t, f.db, table)
	}
	return state
}
