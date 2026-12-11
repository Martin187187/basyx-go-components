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
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestStockAASXAsyncJobsThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "aasx-async"}})
	require.NoError(t, err)
	raw, err := os.ReadFile(aasxStockPolicy)
	require.NoError(t, err)
	archive, err := os.ReadFile(aasxUploadFixture)
	require.NoError(t, err)
	directory := t.TempDir()
	environment := []string{
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=true", "POSTGRES_MAXOPENCONNECTIONS=4",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, directory, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, directory, "policy.json", raw),
	}
	legacyEnvironment := append(append([]string{}, environment...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	urls := [2]string{
		startPolicyService(t, processBinary(t, "aasxfileserverservice"), legacyEnvironment),
		startStockAASX(t, candidate, raw, environment, true),
	}
	token := func(actor, role string) string {
		claims := map[string]any{"iss": issuer, "aud": "aasx-async", "sub": actor, "exp": time.Now().Add(time.Hour).Unix()}
		if role != "" {
			claims["role"] = role
		}
		return "Bearer " + sign(claims)
	}
	for i, endpoint := range urls {
		t.Run([]string{"legacy", "guarded"}[i], func(t *testing.T) {
			db := []*scopeFixture{legacy, candidate}[i]
			verifyAsyncAASXCompletion(t, endpoint, token, archive)
			verifyAsyncAASXFailure(t, db, endpoint, token)
		})
	}
	var schema string
	require.NoError(t, readRow(t, candidate.db, dialect.From(goqu.S("basyx_enforcement").Table("relationship_scope")).
		Select("schema_name").Where(goqu.C("scope_name").Eq("alpha")), &schema))
	var leases int
	require.NoError(t, readRow(t, candidate.db, dialect.From(goqu.S(schema).Table("aasx_protected_upload")).Select(goqu.COUNT("*")), &leases))
	require.Zero(t, leases)
}

func verifyAsyncAASXCompletion(t *testing.T, endpoint string, token func(string, string) string, archive []byte) {
	t.Helper()
	owner := token("owner", "viewer")
	handle, location := submitAASXAsync(t, endpoint, owner, archive)
	result := waitAASXAsyncResult(t, endpoint, handle, owner)
	require.JSONEq(t, `{"executionState":"Completed","success":true}`, string(result.Body))
	status := readJobStatusWithoutRedirect(t, location, owner)
	require.Equal(t, http.StatusFound, status.Status, string(status.Body))
	require.Equal(t, endpoint+"/packages-async/result/"+common.EncodeString(handle), status.Header.Get("Location"))
	foreign := testenv.DoHTTP(t, http.MethodGet, status.Header.Get("Location"), nil, map[string]string{"Authorization": token("foreign", "viewer")})
	require.Equal(t, http.StatusNotFound, foreign.Status)
	anonymous := testenv.DoHTTP(t, http.MethodGet, status.Header.Get("Location"), nil, nil)
	require.Equal(t, http.StatusUnauthorized, anonymous.Status)
}

func verifyAsyncAASXFailure(t *testing.T, f *scopeFixture, endpoint string, token func(string, string) string) {
	t.Helper()
	caller := token("failed", "viewer")
	before := rowCount(t, f.db, "pg_largeobject_metadata")
	count := rowCount(t, f.db, "aasx_package")
	handle, _ := submitAASXAsync(t, endpoint, caller, []byte("not an AASX archive"))
	result := waitAASXAsyncResult(t, endpoint, handle, caller)
	var payload struct {
		ExecutionState string `json:"executionState"`
	}
	require.NoError(t, json.Unmarshal(result.Body, &payload))
	require.Equal(t, "Failed", payload.ExecutionState)
	require.Equal(t, before, rowCount(t, f.db, "pg_largeobject_metadata"))
	require.Equal(t, count, rowCount(t, f.db, "aasx_package"))
	revoked := testenv.DoHTTP(t, http.MethodGet, endpoint+"/packages-async/result/"+common.EncodeString(handle), nil,
		map[string]string{"Authorization": token("failed", "")})
	require.Equal(t, http.StatusForbidden, revoked.Status)
}

func submitAASXAsync(t *testing.T, endpoint, authorization string, archive []byte) (string, string) {
	t.Helper()
	body, contentType := aasxPackageMultipart(t, archive, "ordinary.aasx")
	result := testenv.DoHTTP(t, http.MethodPost, endpoint+"/packages-async", body, map[string]string{"Authorization": authorization, "Content-Type": contentType})
	require.Equal(t, http.StatusAccepted, result.Status, string(result.Body))
	var payload struct {
		Handle string `json:"handleId"`
	}
	require.NoError(t, json.Unmarshal(result.Body, &payload))
	require.Regexp(t, `^AASXFS-UPLOAD-[A-Za-z0-9_-]{43}$`, payload.Handle)
	location := result.Header.Get("Location")
	require.Equal(t, endpoint+"/packages-async/status/"+common.EncodeString(payload.Handle), location)
	return payload.Handle, location
}

func waitAASXAsyncResult(t *testing.T, endpoint, handle, authorization string) testenv.HTTPResult {
	t.Helper()
	var result testenv.HTTPResult
	require.Eventually(t, func() bool {
		result = testenv.DoHTTP(t, http.MethodGet, endpoint+"/packages-async/result/"+common.EncodeString(handle), nil, map[string]string{"Authorization": authorization})
		return result.Status == http.StatusOK
	}, 15*time.Second, 30*time.Millisecond)
	return result
}

func readJobStatusWithoutRedirect(t *testing.T, endpoint, authorization string) testenv.HTTPResult {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", authorization)
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// #nosec G704 -- endpoint is the loopback status URL just asserted by the fixture.
	response, err := client.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return testenv.HTTPResult{Status: response.StatusCode, Header: response.Header, Body: body}
}

func TestAASXAsyncJobsDrainBeforeCutover(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	legacy := dialect.Insert(goqu.T("async_job")).Rows(goqu.Record{
		"handle_id": "aasx-running", "manager_key": asyncjob.AASXUploadJobs, "job_kind": "aasx-package-upload",
		"execution_state": "Running", "owner_key": "fixture", "worker_id": "fixture",
	})
	runLegacyDescriptorJobChange(t, f.db, legacy)
	require.ErrorContains(t, f.migrate(t, f.split()...), "BASYXCFG-ENFORCEMENT-AASXJOBS")
	var mode string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &mode))
	require.Equal(t, "legacy", mode)
	runLegacyDescriptorJobChange(t, f.db, dialect.Update("async_job").Set(goqu.Record{
		"execution_state": "Completed", "expires_at": time.Now().Add(time.Hour),
	}).Where(goqu.C("handle_id").Eq("aasx-running")))
	require.ErrorContains(t, f.migrate(t, f.split()...), "BASYXCFG-ENFORCEMENT-AASXJOBS")
	runLegacyDescriptorJobChange(t, f.db, dialect.Update("async_job").Set(goqu.Record{
		"expires_at": time.Now().Add(-time.Hour),
	}).Where(goqu.C("handle_id").Eq("aasx-running")))
	require.NoError(t, f.migrate(t, f.split()...))
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &mode))
	require.Equal(t, "migrated", mode)
	query, args, err := legacy.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.ErrorContains(t, err, "ENFORCEMENT-AASXJOBS-LEGACY")
}
