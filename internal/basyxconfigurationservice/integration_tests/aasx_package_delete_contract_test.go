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
	"database/sql"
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

func TestScopedAASXPackageDeleteThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	seedAASXReadFixture(t, f, []byte("package contents"))
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "aasx-delete"}})
	require.NoError(t, err)
	policy, err := os.ReadFile(aasxStockPolicy)
	require.NoError(t, err)
	endpoint := startStockAASX(t, f, policy, []string{
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=true",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, t.TempDir(), "trust.json", trust),
	}, true)
	credentials := func(actor, role string) string {
		claims := map[string]any{"iss": issuer, "aud": "aasx-delete", "sub": actor, "exp": time.Now().Add(time.Hour).Unix()}
		if role != "" {
			claims["role"] = role
		}
		return "Bearer " + sign(claims)
	}
	scopes := []*sql.DB{f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")}
	uid, oid := aasxDeleteIdentity(t, f, "package-first")
	key := rebac.ResourceKey(rebac.TypeAASXPackage, uid)
	heads := []rebac.AuditVerification{
		seedAASXDeleteScope(t, f, scopes[0], issuer, "owner-alpha", uid),
		seedAASXDeleteScope(t, f, scopes[1], issuer, "owner-beta", uid),
	}
	verifyAASXOwnerDelete(t, f, endpoint, credentials, oid)
	for i, scoped := range scopes {
		verifyAASXDeleteAudit(t, scoped, key, heads[i])
	}
	verifyAASXSharedStorageGuard(t, f, endpoint, credentials("stock-reader", "viewer"))
}

func aasxDeleteIdentity(t *testing.T, f *scopeFixture, id string) (string, int64) {
	t.Helper()
	var uid string
	var oid int64
	require.NoError(t, readRow(t, f.db, dialect.From("aasx_package").
		Select("auth_uuid", goqu.Cast(goqu.C("file_oid"), "bigint")).Where(goqu.C("package_id").Eq(id)), &uid, &oid))
	return uid, oid
}

func seedAASXDeleteScope(t *testing.T, f *scopeFixture, scoped *sql.DB, issuer, actor, uid string) rebac.AuditVerification {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeAASXPackage, uid)
	relationship := grant(key)
	relationship.SubjectIssuer, relationship.SubjectName, relationship.SubjectKey = issuer, actor, rebac.UserKey(issuer, actor)
	require.True(t, insertGrant(t, scoped, relationship))
	hash := sha256.Sum256([]byte(actor))
	execDiscoveryDeleteFixture(t, scoped, dialect.Insert("rebac_invitation").Rows(goqu.Record{
		"id": goqu.Func("gen_random_uuid"), "token_hash": hash[:], "object_key": key, "object_type": rebac.TypeAASXPackage,
		"object_uuid": uid, "relation": "viewer", "expires_at": time.Now().Add(time.Hour), "max_uses": 1, "created_by": actor,
	}))
	execDiscoveryDeleteFixture(t, scoped, dialect.Insert("rebac_object_revision").Rows(goqu.Record{"object_key": key, "revision": 17}))
	ns := scopedDeleteAuditSchema(t, scoped)
	recordDeleteFixtureAudit(t, f.db, ns, key, rebac.AuditInvitationCreated, actor, "{}")
	head, err := rebac.VerifyAuditTrail(t.Context(), scoped, nil, "")
	require.NoError(t, err)
	require.True(t, head.Valid)
	return head
}

func verifyAASXOwnerDelete(t *testing.T, f *scopeFixture, endpoint string, credentials func(string, string) string, oid int64) {
	t.Helper()
	target := endpoint + "/packages/" + common.EncodeString("package-first")
	alpha := map[string]string{"Authorization": credentials("owner-alpha", "")}
	beta := map[string]string{"Authorization": credentials("owner-beta", "")}
	prior := testenv.DoHTTP(t, http.MethodGet, target, nil, alpha)
	require.Equal(t, http.StatusOK, prior.Status, string(prior.Body))
	tag := prior.Header.Get("ETag")
	require.NotEmpty(t, tag)
	require.Equal(t, http.StatusForbidden, testenv.DoHTTP(t, http.MethodDelete, target, nil, beta).Status)
	alpha["If-Match"] = `"old"`
	require.Equal(t, http.StatusPreconditionFailed, testenv.DoHTTP(t, http.MethodDelete, target, nil, alpha).Status)
	delete(alpha, "If-Match")
	require.Equal(t, tag, testenv.DoHTTP(t, http.MethodGet, target, nil, alpha).Header.Get("ETag"))
	alpha["If-Match"] = tag
	result := testenv.DoHTTP(t, http.MethodDelete, target, nil, alpha)
	require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
	require.Empty(t, result.Header.Get("ETag"))
	assertAASXDeleteFixtureCount(t, f.db, "aasx_package", goqu.C("package_id").Eq("package-first"), 0)
	assertAASXDeleteFixtureCount(t, f.db, "aasx_package_aas_id", goqu.C("package_db_id").Eq(10), 0)
	assertAASXDeleteFixtureCount(t, f.db, "pg_largeobject_metadata", goqu.C("oid").Eq(oid), 0)
}

func verifyAASXDeleteAudit(t *testing.T, db *sql.DB, key string, expected rebac.AuditVerification) {
	t.Helper()
	for _, rel := range []string{"rebac_grant", "rebac_invitation", "rebac_object_revision"} {
		assertAASXDeleteFixtureCount(t, db, rel, goqu.C("object_key").Eq(key), 0)
	}
	head, err := rebac.VerifyAuditTrail(t.Context(), db, nil, expected.HeadHash)
	require.NoError(t, err)
	require.Equal(t, expected, head)
}

func verifyAASXSharedStorageGuard(t *testing.T, f *scopeFixture, endpoint, authorization string) {
	t.Helper()
	_, oid := aasxDeleteIdentity(t, f, "package-tail")
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("aasx_package").Rows(goqu.Record{
		"package_id": "imported-peer", "file_oid": oid, "file_name": "peer.aasx",
	}))
	reply := testenv.DoHTTP(t, http.MethodDelete, endpoint+"/packages/"+common.EncodeString("package-tail"), nil,
		map[string]string{"Authorization": authorization})
	require.Equal(t, http.StatusServiceUnavailable, reply.Status, string(reply.Body))
	assertAASXDeleteFixtureCount(t, f.db, "aasx_package", goqu.C("file_oid").Eq(oid), 2)
	assertAASXDeleteFixtureCount(t, f.db, "pg_largeobject_metadata", goqu.C("oid").Eq(oid), 1)
}

func assertAASXDeleteFixtureCount(t *testing.T, db *sql.DB, relation string, predicate goqu.Expression, expected int) {
	t.Helper()
	var count int
	require.NoError(t, readRow(t, db, dialect.From(relation).Select(goqu.COUNT("*")).Where(predicate), &count))
	require.Equal(t, expected, count, relation)
}
