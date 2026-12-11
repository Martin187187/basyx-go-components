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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const aasxStockPolicy = "../../aasxfileserver/integration_tests/security_env/access-rules.json"

func TestStockAASXPackageReadsThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	data := bytes.Repeat([]byte("package contents cross multiple chunks"), 20000)
	seedAASXReadFixture(t, legacy, data)
	seedAASXReadFixture(t, candidate, data)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "aasx-read"}})
	require.NoError(t, err)
	raw, err := os.ReadFile(aasxStockPolicy)
	require.NoError(t, err)
	dir := t.TempDir()
	baseEnv := []string{
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", raw),
		"POSTGRES_MAXOPENCONNECTIONS=1", "POSTGRES_MAXIDLECONNECTIONS=1",
	}
	legacyEnv := append(append([]string{}, baseEnv...), "POSTGRES_DSN="+legacy.url.String(), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always")
	legacyURL := startPolicyService(t, processBinary(t, "aasxfileserverservice"), legacyEnv)
	candidateURL := startStockAASX(t, candidate, raw, baseEnv, false)
	authorized := "Bearer " + sign(map[string]any{"iss": issuer, "aud": "aasx-read", "sub": "stock", "role": "viewer", "exp": time.Now().Add(time.Hour).Unix()})
	urls := [2]string{legacyURL, candidateURL}
	verifyAASXLists(t, urls, authorized)
	verifyAASXDownloads(t, urls, authorized, data)
}

func seedAASXReadFixture(t *testing.T, f *scopeFixture, data []byte) {
	t.Helper()
	for pos, entry := range []struct {
		id     string
		aasIDs []string
	}{
		{"package-first", []string{"z", "a", "needle"}},
		{"package-next", []string{"needle"}},
		{"package-tail", nil},
	} {
		packageDBID := (pos + 1) * 10
		execDiscoveryDeleteFixture(t, f.db, dialect.Insert("aasx_package").Rows(goqu.Record{
			"id": packageDBID, "package_id": entry.id, "file_oid": goqu.Func("lo_from_bytea", 0, data), "file_name": "sample.aasx",
		}))
		for index, aasID := range entry.aasIDs {
			execDiscoveryDeleteFixture(t, f.db, dialect.Insert("aasx_package_aas_id").Rows(goqu.Record{
				"package_db_id": packageDBID, "aas_id": aasID, "position": index,
			}))
		}
		execDiscoveryDeleteFixture(t, f.db, dialect.Insert("resource_revision").Rows(goqu.Record{
			"kind": "aasxPackage", "identifier": entry.id, "revision": packageDBID,
		}))
	}
}

func startStockAASX(t *testing.T, f *scopeFixture, policy []byte, baseEnv []string, installWriter bool) string {
	t.Helper()
	return startStockProtectedProcess(t, f, "aasxfileserverservice", "stock-aasx", policy, baseEnv, installWriter)
}

func startStockProtectedProcess(t *testing.T, f *scopeFixture, service, origin string, policy []byte, baseEnv []string, installWriter bool) string {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	logins := []string{f.protected}
	scopes := f.split()
	scopes[0].Controllers, scopes[0].Readers = []string{f.reader}, nil
	scopes[0].ProtectedReaders = []string{f.protected}
	scopes[0].StartupPublisher = f.alpha
	if installWriter {
		scopes[0].ProtectedWriters = []string{f.old}
		logins = append(logins, f.old)
	}
	keys := f.installReadKeys(t, logins...)
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), policy, origin)
	require.NoError(t, err)
	env := append(append([]string{}, baseEnv...),
		"ABAC_POLICY_FILE_IMPORT=never", "RLS_PV_ENABLED=true", "POSTGRES_DSN="+policyProcessDSN(f, f.reader),
		"RLS_PV_PROTECTED_READER_DSN="+policyProcessDSN(f, f.protected),
		"RLS_PV_BINDING_KEY_FILE="+privateFile(t, t.TempDir(), "reader.key", []byte(keys[f.protected])),
	)
	if installWriter {
		env = append(env, "RLS_PV_PROTECTED_WRITER_DSN="+policyProcessDSN(f, f.old),
			"RLS_PV_WRITER_BINDING_KEY_FILE="+privateFile(t, t.TempDir(), "writer.key", []byte(keys[f.old])))
	}
	return startPolicyService(t, processBinary(t, service), env)
}

func verifyAASXLists(t *testing.T, urls [2]string, authorization string) {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	headers := map[string]string{"Authorization": authorization}
	for _, tc := range []struct{ path, body string }{
		{"/packages?limit=1", `{"paging_metadata":{"cursor":"MjA"},"result":[{"packageId":"package-first","aasIds":["z","a","needle"]}]}`},
		{"/packages?limit=1&cursor=" + encode([]byte("20")), `{"paging_metadata":{},"result":[{"packageId":"package-tail"}]}`},
		{"/packages?aasId=" + encode([]byte("  needle ")), `{"paging_metadata":{},"result":[{"packageId":"package-first","aasIds":["z","a","needle"]},{"packageId":"package-next","aasIds":["needle"]}]}`},
	} {
		for _, endpoint := range urls {
			got := testenv.DoHTTP(t, http.MethodGet, endpoint+tc.path, nil, headers)
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
			require.JSONEq(t, tc.body, string(got.Body))
			require.Empty(t, got.Header.Get("ETag"))
		}
	}
}

func verifyAASXDownloads(t *testing.T, urls [2]string, authorization string, data []byte) {
	t.Helper()
	path := "/packages/" + base64.RawURLEncoding.EncodeToString([]byte("package-first"))
	var tag string
	for _, endpoint := range urls {
		full := testenv.DoHTTP(t, http.MethodGet, endpoint+path, nil, map[string]string{"Authorization": authorization})
		require.Equal(t, http.StatusOK, full.Status)
		require.Equal(t, sha256.Sum256(data), sha256.Sum256(full.Body))
		require.Equal(t, "sample.aasx", full.Header.Get("X-FileName"))
		require.NotEmpty(t, full.Header.Get("ETag"))
		if tag != "" {
			require.Equal(t, tag, full.Header.Get("ETag"))
		}
		tag = full.Header.Get("ETag")
		matched := testenv.DoHTTP(t, http.MethodGet, endpoint+path, nil, map[string]string{"Authorization": authorization, "If-None-Match": tag})
		require.Equal(t, http.StatusNotModified, matched.Status)
		require.Empty(t, matched.Body)
		denied := testenv.DoHTTP(t, http.MethodGet, endpoint+path, nil, nil)
		require.Equal(t, http.StatusForbidden, denied.Status)
		require.Empty(t, denied.Header.Get("ETag"))
	}
}
