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
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestStockAASXPackagePutThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	seedAASXReadFixture(t, legacy, []byte("original package"))
	seedAASXReadFixture(t, candidate, []byte("original package"))
	data, err := os.ReadFile(aasxUploadFixture)
	require.NoError(t, err)
	policy, err := os.ReadFile(aasxStockPolicy)
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "aasx-put"}})
	require.NoError(t, err)
	dir := t.TempDir()
	baseEnv := []string{
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=true", "SERVER_CONDITIONALREQUESTS_REQUIREIFMATCH=true",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", policy),
	}
	legacyEnv := append(append([]string{}, baseEnv...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	urls := [2]string{
		startPolicyService(t, processBinary(t, "aasxfileserverservice"), legacyEnv),
		startStockAASX(t, candidate, policy, baseEnv, true),
	}
	token := "Bearer " + sign(map[string]any{"iss": issuer, "aud": "aasx-put", "sub": "stock", "role": "viewer", "exp": time.Now().Add(time.Hour).Unix()})
	for i, f := range []*scopeFixture{legacy, candidate} {
		var next int64
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("setval", "public.basyx_resource_revision_seq", 100)), &next))
		verifyAASXPutLifecycle(t, f, urls[i], token, data)
	}
	verifyAASXPutProtectsAliasedStorage(t, candidate, urls[1], token, data)
}

func aasxPutFixture(t *testing.T, endpoint, id, authorization, filename string, data []byte, extra map[string]string) testenv.HTTPResult {
	t.Helper()
	body, contentType := aasxPackageMultipart(t, data, filename)
	headers := map[string]string{"Content-Type": contentType, "Authorization": authorization}
	for key, value := range extra {
		headers[key] = value
	}
	return testenv.DoHTTP(t, http.MethodPut, endpoint+"/packages/"+common.EncodeString(id), body, headers)
}

func verifyAASXPutLifecycle(t *testing.T, f *scopeFixture, endpoint, authorization string, data []byte) {
	t.Helper()
	target := endpoint + "/packages/" + common.EncodeString("package-first")
	prior := testenv.DoHTTP(t, http.MethodGet, target, nil, map[string]string{"Authorization": authorization})
	require.Equal(t, http.StatusOK, prior.Status)
	tag := prior.Header.Get("ETag")
	require.NotEmpty(t, tag)
	uid, oid := aasxDeleteIdentity(t, f, "package-first")
	missing := aasxPutFixture(t, endpoint, "package-first", authorization, "new.aasx", data, nil)
	require.Equal(t, http.StatusPreconditionRequired, missing.Status, string(missing.Body))
	stale := aasxPutFixture(t, endpoint, "package-first", authorization, "new.aasx", data, map[string]string{"If-Match": `"stale"`})
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	sameUID, sameOID := aasxDeleteIdentity(t, f, "package-first")
	require.Equal(t, uid, sameUID)
	require.Equal(t, oid, sameOID)
	matched := aasxPutFixture(t, endpoint, "package-first", authorization, "", data, map[string]string{"If-Match": tag})
	require.Equal(t, http.StatusNoContent, matched.Status, string(matched.Body))
	require.Empty(t, matched.Header.Get("ETag"))
	require.Empty(t, matched.Header.Get("Location"))
	newUID, newOID := aasxDeleteIdentity(t, f, "package-first")
	require.Equal(t, uid, newUID)
	require.NotEqual(t, oid, newOID)
	assertAASXDeleteFixtureCount(t, f.db, "pg_largeobject_metadata", goqu.C("oid").Eq(oid), 0)
	got := testenv.DoHTTP(t, http.MethodGet, target, nil, map[string]string{"Authorization": authorization})
	require.Equal(t, http.StatusOK, got.Status)
	require.NotEqual(t, tag, got.Header.Get("ETag"))
	require.Equal(t, "sample.aasx", got.Header.Get("X-FileName"))
	require.Equal(t, sha256.Sum256(data), sha256.Sum256(got.Body))
	created := aasxPutFixture(t, endpoint, "package-new", authorization, "", data, map[string]string{"If-None-Match": "*"})
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.Equal(t, "/packages/"+common.EncodeString("package-new"), created.Header.Get("Location"))
	require.Empty(t, created.Header.Get("ETag"))
	require.JSONEq(t, `{"packageId":"package-new","aasIds":["one","two"]}`, string(created.Body))
}

func verifyAASXPutProtectsAliasedStorage(t *testing.T, f *scopeFixture, endpoint, authorization string, data []byte) {
	t.Helper()
	uid, oid := aasxDeleteIdentity(t, f, "package-first")
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("aasx_package").Rows(goqu.Record{
		"package_id": "imported-peer", "file_oid": oid, "file_name": "peer.aasx",
	}))
	target := endpoint + "/packages/" + common.EncodeString("package-first")
	before := testenv.DoHTTP(t, http.MethodGet, target, nil, map[string]string{"Authorization": authorization})
	require.Equal(t, http.StatusOK, before.Status)
	scope := f.service(t, f.beta, "beta")
	fixtureGrant := grant(rebac.ResourceKey(rebac.TypeAASXPackage, uid))
	require.True(t, insertGrant(t, scope, fixtureGrant))
	priorLOs := rowCount(t, f.db, "pg_largeobject_metadata")
	rejected := aasxPutFixture(t, endpoint, "package-first", authorization, "changed.aasx", data, map[string]string{"If-Match": before.Header.Get("ETag")})
	require.Equal(t, http.StatusServiceUnavailable, rejected.Status, string(rejected.Body))
	require.Equal(t, priorLOs, rowCount(t, f.db, "pg_largeobject_metadata"))
	assertAASXDeleteFixtureCount(t, f.db, "aasx_package", goqu.C("file_oid").Eq(oid), 2)
	assertAASXDeleteFixtureCount(t, scope, "rebac_grant", goqu.C("object_key").Eq(fixtureGrant.ObjectKey), 1)
}
