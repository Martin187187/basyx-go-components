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
	"database/sql"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const aasxUploadFixture = "../../aasenvironment/integration_tests/testdata/IESEDriveMotorDM3000.aasx"

func TestStockAASXPackageCreatesThroughOrdinaryService(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "aasx-upload"}})
	require.NoError(t, err)
	policy, err := os.ReadFile(aasxStockPolicy)
	require.NoError(t, err)
	file, err := os.ReadFile(aasxUploadFixture)
	require.NoError(t, err)
	dir := t.TempDir()
	baseEnv := []string{
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=true",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"ABAC_MODELPATH=" + privateFile(t, dir, "policy.json", policy),
		"GENERAL_UPLOADMAXSIZEBYTES=" + strconv.Itoa(len(file)+10),
	}
	legacyEnv := append(append([]string{}, baseEnv...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always", "POSTGRES_DSN="+legacy.url.String())
	legacyURL := startPolicyService(t, processBinary(t, "aasxfileserverservice"), legacyEnv)
	candidateURL := startStockAASX(t, candidate, policy, baseEnv, true)
	candidateScope := candidate.service(t, candidate.alpha, "alpha")
	creator := grant("repository:aasx_package")
	creator.Relation, creator.SubjectIssuer, creator.SubjectName, creator.SubjectKey = rebac.RelationCreator, issuer, "creator", rebac.UserKey(issuer, "creator")
	require.True(t, insertGrant(t, legacy.db, creator))
	require.True(t, insertGrant(t, candidateScope, creator))
	token := func(actor, role string) string {
		claims := map[string]any{"iss": issuer, "aud": "aasx-upload", "sub": actor, "exp": time.Now().Add(time.Hour).Unix()}
		if role != "" {
			claims["role"] = role
		}
		return "Bearer " + sign(claims)
	}
	for i, endpoint := range []string{legacyURL, candidateURL} {
		t.Run([]string{"legacy", "guarded"}[i], func(t *testing.T) {
			db := []*sql.DB{legacy.db, candidate.db}[i]
			scoped := []*sql.DB{legacy.db, candidateScope}[i]
			verifyAASXUploadResponse(t, endpoint, db, scoped, file, token("creator", ""), "creator")
			verifyAASXUploadRejection(t, endpoint, db, file, token("stock", "viewer"))
		})
	}
	requireAASXUploadAssociation(t, candidate.db)
}

func postAASXFixture(t *testing.T, endpoint, authorization string, file []byte, extra map[string]string) testenv.HTTPResult {
	t.Helper()
	body, contentType := aasxPackageMultipart(t, file, "original.aasx")
	headers := map[string]string{"Content-Type": contentType, "Authorization": authorization}
	for key, value := range extra {
		headers[key] = value
	}
	return testenv.DoHTTP(t, http.MethodPost, endpoint+"/packages", body, headers)
}

func aasxPackageMultipart(t *testing.T, file []byte, filename string) ([]byte, string) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	require.NoError(t, form.WriteField("aasIds", " one "))
	part, err := form.CreateFormFile("file", filename)
	require.NoError(t, err)
	_, err = part.Write(file)
	require.NoError(t, err)
	require.NoError(t, form.WriteField("aasIds", "one"))
	require.NoError(t, form.WriteField("aasIds", "two"))
	require.NoError(t, form.Close())
	return body.Bytes(), form.FormDataContentType()
}

func verifyAASXUploadResponse(t *testing.T, endpoint string, db, scoped *sql.DB, file []byte, authorization, actor string) {
	t.Helper()
	created := postAASXFixture(t, endpoint, authorization, file, map[string]string{"If-Match": "*"})
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	var descriptor struct {
		ID     string   `json:"packageId"`
		AASIDs []string `json:"aasIds"`
	}
	require.NoError(t, json.Unmarshal(created.Body, &descriptor))
	require.Regexp(t, `^pkg-[A-Za-z0-9_-]{32}$`, descriptor.ID)
	require.Equal(t, []string{"one", "two"}, descriptor.AASIDs)
	require.Equal(t, "/packages/"+common.EncodeString(descriptor.ID), created.Header.Get("Location"))
	tag := created.Header.Get("ETag")
	require.Regexp(t, `^"\d+-[0-9a-f]{8}"$`, tag)
	get := testenv.DoHTTP(t, http.MethodGet, endpoint+created.Header.Get("Location"), nil, map[string]string{"Authorization": authorization})
	require.Equal(t, http.StatusOK, get.Status)
	require.Equal(t, sha256.Sum256(file), sha256.Sum256(get.Body))
	require.Equal(t, "original.aasx", get.Header.Get("X-FileName"))
	var uid string
	require.NoError(t, readRow(t, db, dialect.From("aasx_package").Select("auth_uuid").Where(goqu.C("package_id").Eq(descriptor.ID)), &uid))
	grants, err := rebac.ListGrants(t.Context(), scoped, rebac.ResourceKey(rebac.TypeAASXPackage, uid))
	require.NoError(t, err)
	require.Len(t, grants, 1)
	require.Equal(t, actor, grants[0].SubjectName)
	require.Equal(t, rebac.RelationOwner, grants[0].Relation)
}

func verifyAASXUploadRejection(t *testing.T, endpoint string, db *sql.DB, file []byte, authorization string) {
	t.Helper()
	type rejected struct {
		file    []byte
		headers map[string]string
		status  int
	}
	base := rowCount(t, db, "pg_largeobject_metadata")
	stored := rowCount(t, db, "aasx_package")
	for _, test := range []rejected{
		{[]byte("not an AASX"), nil, http.StatusBadRequest},
		{append(append([]byte{}, file...), make([]byte, 11)...), nil, http.StatusRequestEntityTooLarge},
		{nil, map[string]string{"If-Match": `"stale"`}, http.StatusPreconditionFailed},
		{nil, map[string]string{"If-None-Match": "*"}, http.StatusPreconditionFailed},
	} {
		r := postAASXFixture(t, endpoint, authorization, test.file, test.headers)
		require.Equal(t, test.status, r.Status, string(r.Body))
		require.Empty(t, r.Header.Get("Location"))
		require.Empty(t, r.Header.Get("ETag"))
		require.Equal(t, base, rowCount(t, db, "pg_largeobject_metadata"))
		require.Equal(t, stored, rowCount(t, db, "aasx_package"))
	}
}

func requireAASXUploadAssociation(t *testing.T, db *sql.DB) {
	t.Helper()
	before := rowCount(t, db, "pg_largeobject_metadata")
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	stage := goqu.S("basyx_enforcement").Table("binary_upload_stage")
	query, args, err := dialect.Insert(stage).Rows(goqu.Record{
		"tx": goqu.Func("pg_current_xact_id"), "login": goqu.L("session_user"), "principal": goqu.Cast(goqu.V("{}"), "jsonb"),
		"file_oid": goqu.Func("lo_from_bytea", 0, []byte("transient test upload")), "maximum_bytes": 2048,
	}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	require.ErrorContains(t, tx.Commit(), "ENFORCEMENT-AASXUPLOAD-INCOMPLETE")
	require.Equal(t, before, rowCount(t, db, "pg_largeobject_metadata"))
	var remaining int
	require.NoError(t, readRow(t, db, dialect.From(stage).Select(goqu.COUNT("*")), &remaining))
	require.Zero(t, remaining)
}
