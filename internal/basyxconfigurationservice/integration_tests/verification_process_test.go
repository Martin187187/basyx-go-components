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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const emptyVerificationPackage = `{}`

func verificationRule(subject, route, right string) map[string]any {
	rule := elementReadTestRule(subject, route)
	rule["ACL"].(map[string]any)["RIGHTS"] = []string{right}
	return rule
}

func verificationRules() []map[string]any {
	fieldCondition := verificationRule("verificationCondition", common.VerificationPath, "EXECUTE")
	fieldCondition["FORMULA"] = map[string]any{"$and": []any{fieldCondition["FORMULA"], queryFieldEquals("$sm#idShort", "Deferred")}}
	masked := verificationRule("verificationMasked", common.VerificationPath, "EXECUTE")
	masked["FILTER"] = map[string]any{"FRAGMENT": "$sme#value", "CONDITION": map[string]bool{"$boolean": false}}
	return []map[string]any{
		verificationRule("verificationExecute", common.VerificationPath, "EXECUTE"),
		verificationRule("verificationRead", common.VerificationPath, "READ"),
		verificationRule("verificationOtherRoute", "/submodels/*", "EXECUTE"),
		verificationRule("verificationWildcard", "*", "EXECUTE"),
		verificationRule("verificationAll", "*", "ALL"),
		fieldCondition,
		masked,
	}
}

func verificationRequest(t *testing.T, client environmentReadClient, subject, format string, body []byte) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Content-Type": format, "If-Match": `"no-version"`}
	if subject != "" {
		headers["Authorization"] = "Bearer " + client.issue(subject, "environment-read", time.Now().Add(time.Hour))
	}
	return testenv.DoHTTP(t, http.MethodPost, client.base+common.VerificationPath, body, headers)
}

func checkVerificationStatus(t *testing.T, client environmentReadClient, subject string, status int) testenv.HTTPResult {
	t.Helper()
	res := verificationRequest(t, client, subject, "application/json", []byte(emptyVerificationPackage))
	require.Equal(t, status, res.Status, "%s: %s", subject, res.Body)
	require.Empty(t, res.Header.Get("ETag"))
	return res
}

func checkVerificationMounts(t *testing.T, clients []descriptionProcess) {
	t.Helper()
	for _, process := range clients {
		t.Run("verify/"+process.name, func(t *testing.T) {
			ok := checkVerificationStatus(t, process.client, "verificationExecute", http.StatusOK)
			require.JSONEq(t, `{"valid":true,"format":"json","assetAdministrationShellCount":0,"submodelCount":0,"conceptDescriptionCount":0,"messages":[]}`, string(ok.Body))
			for _, subject := range []string{"verificationCondition", "verificationMasked", "verificationWildcard", "verificationAll"} {
				got := checkVerificationStatus(t, process.client, subject, http.StatusOK)
				require.JSONEq(t, string(ok.Body), string(got.Body))
			}
			for _, subject := range []string{"verificationRead", "verificationOtherRoute", "verificationStranger", ""} {
				checkVerificationStatus(t, process.client, subject, http.StatusForbidden)
			}
			denied := verificationRequest(t, process.client, "verificationRead", "application/json", []byte("{"))
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
			invalid := verificationRequest(t, process.client, "verificationExecute", "application/json", []byte("{"))
			require.Equal(t, http.StatusBadRequest, invalid.Status, string(invalid.Body))
		})
	}
}

func checkVerificationFormatsAndLimits(t *testing.T, f *scopeFixture, env, companyEnv []string, client environmentReadClient) {
	t.Helper()
	const actor = "verificationExecute"
	const xml = `<environment xmlns="https://admin-shell.io/aas/3/2"><assetAdministrationShells /><submodels /><conceptDescriptions /></environment>`
	response := verificationRequest(t, client, actor, "application/xml", []byte(xml))
	checkVerificationFormat(t, response, "xml")
	path := filepath.Join("..", "..", "aasenvironment", "integration_tests", "testdata", "ProductionPlanSFKL.aasx")
	archive, err := os.ReadFile(path) // #nosec G304 -- shared repository package fixture.
	require.NoError(t, err)
	checkTemporaryVerificationArchive(t, f, client, archive)

	binary := processBinary(t, "aasxfileserverservice")
	limitedEnv := slices.Concat(env, []string{"GENERAL_UPLOADMAXSIZEBYTES=1024", "SERVER_CONTEXTPATH=/mounted"})
	limited := environmentReadClient{base: startPolicyServiceAtContext(t, binary, limitedEnv, "/mounted"), issue: client.issue}
	checkVerificationStatus(t, limited, actor, http.StatusOK)
	tooLarge := verificationRequest(t, limited, actor, "application/json", []byte(emptyVerificationPackage+strings.Repeat(" ", 1024)))
	require.Equal(t, http.StatusRequestEntityTooLarge, tooLarge.Status, string(tooLarge.Body))
	format, body := multipartVerificationPackage(t, "environment.aasx", archive)
	tooLarge = verificationRequest(t, limited, actor, format, body)
	require.Equal(t, http.StatusRequestEntityTooLarge, tooLarge.Status, string(tooLarge.Body))

	archiveLimitEnv := slices.Concat(env, []string{"GENERAL_AASXMAXPARTCOUNT=1"})
	archiveLimited := environmentReadClient{base: startPolicyService(t, binary, archiveLimitEnv), issue: client.issue}
	before := verificationObjectCount(t, f)
	expansion := verificationRequest(t, archiveLimited, actor, "application/aasx+xml", archive)
	require.Equal(t, http.StatusRequestEntityTooLarge, expansion.Status, string(expansion.Body))
	require.Equal(t, before, verificationObjectCount(t, f))

	disabledEnv := slices.Concat(env, []string{"SERVER_VERIFICATIONENDPOINTAVAILABLE=false"})
	disabled := environmentReadClient{base: startPolicyService(t, binary, disabledEnv), issue: client.issue}
	checkVerificationStatus(t, disabled, actor, http.StatusNotFound)
	public := environmentReadClient{base: startPolicyService(t, processBinary(t, "companylookupservice"), companyEnv), issue: client.issue}
	checkVerificationStatus(t, public, "", http.StatusOK)
}

func verificationObjectCount(t *testing.T, f *scopeFixture) int {
	t.Helper()
	var count int
	table := goqu.S("pg_catalog").Table("pg_largeobject_metadata")
	require.NoError(t, readRow(t, f.db, dialect.From(table).Select(goqu.COUNT("*")), &count))
	return count
}

func checkTemporaryVerificationArchive(t *testing.T, f *scopeFixture, client environmentReadClient, archive []byte) {
	t.Helper()
	before := verificationObjectCount(t, f)
	require.Greater(t, len(archive), 16)
	format, body := multipartVerificationPackage(t, "environment.aasx", archive)
	response := verificationRequest(t, client, "verificationExecute", format, body)
	checkVerificationFormat(t, response, "aasx")
	require.Equal(t, before, verificationObjectCount(t, f))
	response = verificationRequest(t, client, "verificationExecute", "application/aasx+xml", archive[:16])
	require.Equal(t, http.StatusBadRequest, response.Status, string(response.Body))
	require.Equal(t, before, verificationObjectCount(t, f))
}

func checkVerificationFormat(t *testing.T, result testenv.HTTPResult, format string) {
	t.Helper()
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	var response struct {
		Format string `json:"format"`
	}
	require.NoError(t, json.Unmarshal(result.Body, &response))
	require.Equal(t, format, response.Format)
}

func multipartVerificationPackage(t *testing.T, name string, payload []byte) (string, []byte) {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("payload", name)
	require.NoError(t, err)
	_, err = part.Write(payload)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return writer.FormDataContentType(), body.Bytes()
}
