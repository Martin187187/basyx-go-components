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
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const asyncEnvironmentPolicy = `{"AllAccessPermissionRules":{"rules":[
  {"OBJECTS":[{"ROUTE":"/upload-async"}],"ACL":{"ATTRIBUTES":[{"CLAIM":"role"}],"RIGHTS":["CREATE"],"ACCESS":"ALLOW"},"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"editor"}]}},
  {"OBJECTS":[{"ROUTE":"/upload-async/*"}],"ACL":{"ATTRIBUTES":[{"CLAIM":"role"}],"RIGHTS":["READ"],"ACCESS":"ALLOW"},"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"editor"}]}}
]}}`

func TestEnvironmentAsyncCanonicalUpload(t *testing.T) {
	t.Parallel()
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-async"}})
	require.NoError(t, err)
	directory := t.TempDir()
	policy := []byte(asyncEnvironmentPolicy)
	env := []string{"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false", "POSTGRES_MAXOPENCONNECTIONS=2", "SERVER_STRICTVERIFICATION=off",
		"GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false", "GENERAL_DISCOVERYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, directory, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, directory, "policy.json", policy)}
	token := func(actor, role string) string {
		return "Bearer " + sign(map[string]any{"iss": issuer, "aud": "environment-async", "sub": actor, "role": role, "exp": time.Now().Add(time.Hour).Unix()})
	}
	legacy, candidate := newFixture(t), newFixture(t)
	old := append(append([]string{}, env...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	endpoints := [2]string{startPolicyService(t, processBinary(t, "aasenvironmentservice"), old),
		startStockProtectedProcess(t, candidate, "aasenvironmentservice", "environment-async", policy, env, true)}
	contents := map[string]string{
		"/public.txt": strings.Repeat("ordinary async supplementary bytes ", 24000),
		"/secret.txt": "second attachment",
		"/other.txt":  "attachment of the other Submodel",
	}
	archive := buildSerializationFilePackage(t, contents)
	for i, fixture := range []*scopeFixture{legacy, candidate} {
		verifyEnvironmentAsync(t, fixture, endpoints[i], token)
		verifyAsyncEnvironmentFiles(t, fixture, endpoints[i], token("owner", "editor"), archive)
	}
}

func verifyEnvironmentAsync(t *testing.T, fixture *scopeFixture, endpoint string, token func(string, string) string) {
	t.Helper()
	owner := token("owner", "editor")
	path := endpoint + "/upload-async"
	handle, location := acceptEnvironmentAsync(t, path, owner, canonicalUploadDocument)
	resultURI := path + "/result/" + common.EncodeString(handle)
	result := waitEnvironmentAsyncResult(t, resultURI, owner)
	require.Contains(t, string(result.Body), `"executionState":"Completed"`)
	require.Contains(t, string(result.Body), `the uploaded environment was stored completely from mixed.json`)
	status := readJobStatusWithoutRedirect(t, location, owner)
	require.Equal(t, http.StatusFound, status.Status, string(status.Body))
	require.Equal(t, resultURI, status.Header.Get("Location"))
	foreign := testenv.DoHTTP(t, http.MethodGet, resultURI, nil, map[string]string{"Authorization": token("foreign", "editor")})
	require.Equal(t, http.StatusNotFound, foreign.Status)
	revoked := testenv.DoHTTP(t, http.MethodGet, resultURI, nil, map[string]string{"Authorization": token("owner", "viewer")})
	require.Equal(t, http.StatusForbidden, revoked.Status)
	require.Equal(t, 3, rowCount(t, fixture.db, "resource_revision"))
	require.Zero(t, rowCount(t, fixture.db, "pg_largeobject_metadata"))
}

func acceptEnvironmentAsync(t *testing.T, path, authorization, document string) (string, string) {
	t.Helper()
	return environmentAsyncHandle(t, path, submitEnvironmentMultipart(t, path, authorization, document))
}

func environmentAsyncHandle(t *testing.T, path string, accepted testenv.HTTPResult) (string, string) {
	t.Helper()
	require.Equal(t, http.StatusAccepted, accepted.Status, string(accepted.Body))
	var body struct {
		Handle string `json:"handleId"`
	}
	require.NoError(t, json.Unmarshal(accepted.Body, &body))
	require.Regexp(t, `^AASENV-UPLOAD-[A-Za-z0-9_-]{43}$`, body.Handle)
	location := accepted.Header.Get("Location")
	require.Equal(t, path+"/status/"+common.EncodeString(body.Handle), location)
	return body.Handle, location
}

func waitEnvironmentAsyncResult(t *testing.T, resultURI, owner string) testenv.HTTPResult {
	t.Helper()
	var result testenv.HTTPResult
	require.Eventually(t, func() bool {
		result = testenv.DoHTTP(t, http.MethodGet, resultURI, nil, map[string]string{"Authorization": owner})
		return result.Status == http.StatusOK
	}, 15*time.Second, 30*time.Millisecond)
	return result
}

func verifyAsyncEnvironmentFiles(t *testing.T, f *scopeFixture, endpoint, owner string, archive []byte) {
	t.Helper()
	target := endpoint + "/upload-async"
	submit := func() testenv.HTTPResult {
		payload, media := aasxPackageMultipart(t, archive, "async-files.aasx")
		accepted := testenv.DoHTTP(t, http.MethodPost, target, payload, map[string]string{
			"Authorization": owner, "Content-Type": media,
		})
		handle, _ := environmentAsyncHandle(t, target, accepted)
		return waitEnvironmentAsyncResult(t, target+"/result/"+common.EncodeString(handle), owner)
	}
	initialRevisions := rowCount(t, f.db, "resource_revision")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "environment_file_upload_abort"))
	failed := submit()
	require.Contains(t, string(failed.Body), `"executionState":"Failed"`)
	require.Contains(t, string(failed.Body), `"code":"500"`)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "environment_file_upload_allow"))
	require.Equal(t, initialRevisions, rowCount(t, f.db, "resource_revision"))
	require.Zero(t, rowCount(t, f.db, "file_binary_reference"))
	require.Zero(t, rowCount(t, f.db, "pg_largeobject_metadata"))
	completed := submit()
	require.Contains(t, string(completed.Body), `"executionState":"Completed"`)
	require.Contains(t, string(completed.Body), "the uploaded environment was stored completely from async-files.aasx")
	require.Equal(t, 3, rowCount(t, f.db, "file_binary_reference"))
	require.Equal(t, 3, rowCount(t, f.db, "pg_largeobject_metadata"))
}

func TestEnvironmentAsyncQueueDrainBeforeCutover(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	running := dialect.Insert("async_job").Rows(goqu.Record{"handle_id": "running-env", "manager_key": asyncjob.EnvironmentUploadJobs,
		"job_kind": "aasenvironment-upload", "execution_state": "Running", "owner_key": "fixture", "worker_id": "fixture"})
	runLegacyDescriptorJobChange(t, fixture.db, running)
	require.ErrorContains(t, fixture.migrate(t, fixture.split()...), "BASYXCFG-ENFORCEMENT-ENVJOBS")
	expire := dialect.Update("async_job").Set(goqu.Record{"execution_state": "Completed", "expires_at": time.Now().Add(-time.Hour)}).
		Where(goqu.C("handle_id").Eq("running-env"))
	runLegacyDescriptorJobChange(t, fixture.db, expire)
	require.NoError(t, fixture.migrate(t, fixture.split()...))
	query, args, err := running.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = fixture.db.ExecContext(t.Context(), query, args...)
	require.ErrorContains(t, err, "ENFORCEMENT-AASXJOBS-LEGACY")
}
