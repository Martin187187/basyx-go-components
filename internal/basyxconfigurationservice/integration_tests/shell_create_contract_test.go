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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestShellCreateUsesScopedWriterAcrossRepositories(t *testing.T) {
	create := elementReadTestRule("shellAuthor", "/shells", "$aas#idShort")
	create["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	create["FORMULA"] = map[string]any{"$and": []any{create["FORMULA"], queryFieldEquals("$aas#idShort", "Allowed")}}
	f, alpha, issuer, repo, environment, key := directCreateProcesses(t, "aasrepositoryservice", []any{create})
	for _, role := range []string{f.reader, f.protected, f.old} {
		var canInsert, canCreate bool
		query := dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement.insert_shell_reference_batch(bigint,integer,jsonb)", "EXECUTE"), goqu.Func("has_function_privilege", role, "basyx_enforcement.create_shell(text)", "EXECUTE"))
		require.NoError(t, readRow(t, f.db, query, &canInsert, &canCreate))
		require.False(t, canInsert)
		require.Equal(t, role == f.old, canCreate)
		for _, table := range []string{"aas", "aas_payload", "asset_information", "aas_descriptor", "aas_submodel_reference", "aas_submodel_reference_payload", "aas_submodel_reference_key"} {
			var writable bool
			query := dialect.Select(goqu.Func("has_any_column_privilege", role, "public."+table, "SELECT,INSERT,UPDATE,REFERENCES"))
			require.NoError(t, readRow(t, f.db, query, &writable))
			require.False(t, writable, "%s unexpectedly has raw access to %s", role, table)
		}
	}
	for suffix, client := range map[string]environmentReadClient{"repo": repo, "environment": environment} {
		id := "urn:shell:allowed:" + suffix
		response := postScopedShell(t, client, "shellAuthor", id, "Allowed", nil)
		require.Equal(t, http.StatusCreated, response.Status, string(response.Body))
		require.NotEmpty(t, response.Header.Get("ETag"))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(response.Body, &doc))
		require.Equal(t, "Allowed", doc["idShort"])
		require.Equal(t, http.StatusConflict, postScopedShell(t, client, "shellAuthor", id, "Other", nil).Status)
		deniedID := "urn:shell:denied:" + suffix
		require.Equal(t, http.StatusForbidden, postScopedShell(t, client, "shellAuthor", deniedID, "Other", nil).Status)
		require.Zero(t, shellCreateRowCount(t, f.db, deniedID))
		verifyStoredShellReferences(t, f, client, suffix)
		verifyUnqualifiedShellAsset(t, f, client, id+"-asset")
	}
	verifyShellCreatorScope(t, f, alpha, issuer, repo, environment, key)
	verifyConcurrentShellCreates(t, repo, environment)
}

func postScopedShell(t *testing.T, client environmentReadClient, actor, id, short string, references []any) testenv.HTTPResult {
	t.Helper()
	doc := map[string]any{"modelType": "AssetAdministrationShell", "id": id, "idShort": short, "assetInformation": map[string]string{"assetKind": "Instance", "globalAssetId": "urn:asset:" + id}, "displayName": []map[string]string{{"language": "de", "text": "Größe"}}}
	if references != nil {
		doc["submodels"] = references
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return client.request(t, actor, http.MethodPost, "/shells", raw, "")
}

func verifyUnqualifiedShellAsset(t *testing.T, f *scopeFixture, client environmentReadClient, id string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"modelType": "AssetAdministrationShell", "id": id, "idShort": "Allowed",
		"assetInformation": map[string]any{"assetKind": "Instance", "globalAssetId": "urn:asset:" + id, "defaultThumbnail": map[string]string{"path": "/image", "contentType": "image/png"}}})
	require.NoError(t, err)
	response := client.request(t, "shellAuthor", http.MethodPost, "/shells", raw, "")
	require.Equal(t, http.StatusServiceUnavailable, response.Status, string(response.Body))
	require.Zero(t, shellCreateRowCount(t, f.db, id))
}

func shellCreateRowCount(t *testing.T, db *sql.DB, id string) int {
	t.Helper()
	var count int
	require.NoError(t, readRow(t, db, dialect.From("aas").Select(goqu.COUNT("*")).Where(goqu.C("aas_id").Eq(id)), &count))
	return count
}

func verifyShellCreatorScope(t *testing.T, f *scopeFixture, alpha *sql.DB, issuer string, repo, environment environmentReadClient, key []byte) {
	t.Helper()
	beta := f.service(t, f.beta, "beta")
	g := grant(rebac.RepositoryKey(rebac.TypeAAS))
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "creator", rebac.UserKey(issuer, "grantee"), issuer, "grantee"
	require.True(t, insertGrant(t, beta, g))
	const id = "urn:shell:creator"
	refs := []any{createReference("ModelReference", referenceKey("Submodel", "urn:shell:creator:missing-target"))}
	require.Equal(t, http.StatusForbidden, postScopedShell(t, repo, "grantee", id, "Other", refs).Status)
	deniedNew := postScopedShell(t, repo, "shellAuthor", id, "Other", nil)
	newStoreError := deniedShellWriter(t, f, key, issuer, id)
	require.True(t, insertGrant(t, alpha, g))
	created := postScopedShell(t, environment, "grantee", id, "Other", refs)
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	removeTestGrant(t, alpha, g)
	deniedExisting := postScopedShell(t, repo, "shellAuthor", id, "Other", nil)
	require.Equal(t, newStoreError, deniedShellWriter(t, f, key, issuer, id))
	require.Equal(t, publicShellCreateDenial(t, deniedNew), publicShellCreateDenial(t, deniedExisting))
	require.Equal(t, http.StatusForbidden, postScopedShell(t, repo, "grantee", id+"-revoked", "Other", refs).Status)
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id)), &uid))
	owner := dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.Ex{"object_key": rebac.ResourceKey(rebac.TypeAAS, uid), "subject_key": g.SubjectKey, "relation": "owner"})
	var count int
	require.NoError(t, readRow(t, alpha, owner, &count))
	require.Equal(t, 1, count)
	require.NoError(t, readRow(t, beta, owner, &count))
	require.Zero(t, count)
}

func verifyConcurrentShellCreates(t *testing.T, a, b environmentReadClient) {
	t.Helper()
	replies := make(chan testenv.HTTPResult, 2)
	var workers sync.WaitGroup
	for _, api := range []environmentReadClient{a, b} {
		workers.Go(func() { replies <- postScopedShell(t, api, "shellAuthor", "urn:shell:shared-race", "Allowed", nil) })
	}
	workers.Wait()
	close(replies)
	var codes []int
	for result := range replies {
		codes = append(codes, result.Status)
	}
	slices.Sort(codes)
	require.Equal(t, []int{http.StatusCreated, http.StatusConflict}, codes)
}

func publicShellCreateDenial(t *testing.T, response testenv.HTTPResult) model.Message {
	t.Helper()
	require.Equal(t, http.StatusForbidden, response.Status)
	var result model.Result
	require.NoError(t, json.Unmarshal(response.Body, &result))
	require.Len(t, result.Messages, 1)
	diagnostic := result.Messages[0]
	require.Equal(t, "403", diagnostic.Code)
	require.Equal(t, "AASREPO-403-PostAssetAdministrationShell-Forbidden-Forbidden", diagnostic.CorrelationID)
	require.Equal(t, "Error", diagnostic.MessageType)
	require.Equal(t, "403 Denied: AASREPO-PROTECTEDCREATE-DENIED Shell creation is not permitted", diagnostic.Text)
	require.NotEmpty(t, diagnostic.Timestamp)
	diagnostic.Timestamp = ""
	return diagnostic
}

type shellWriterDiagnostic struct {
	sqlState, message, detail, hint, constraint string
}

func deniedShellWriter(t *testing.T, f *scopeFixture, key []byte, issuer, id string) shellWriterDiagnostic {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"modelType": "AssetAdministrationShell", "id": id, "idShort": "Other",
		"assetInformation": map[string]string{"assetKind": "Instance", "globalAssetId": "urn:asset:" + id}})
	require.NoError(t, err)
	return deniedFixedShellPost(t, f, key, issuer, "shellAuthor", id, "/shells", "basyx_enforcement.create_shell", "ENFORCEMENT-CREATESHELL-DENIED", doc)
}

func deniedFixedShellPost(t *testing.T, f *scopeFixture, key []byte, issuer, actor, id, path, operation, reason string, doc []byte) shellWriterDiagnostic {
	t.Helper()
	db, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	hash := sha256.Sum256(doc)
	req := map[string]any{"method": "POST", "scope": "alpha", "path": path, "identifier": id, "elementPath": "",
		"mutationHash": hex.EncodeToString(hash[:]), "subjectKeys": []string{}, "claims": map[string]string{"iss": issuer, "sub": actor}}
	bindReadTestEnvelope(t, tx, key, req)
	query, args, err := dialect.Select(goqu.Func(operation, string(doc))).Prepared(true).ToSQL()
	require.NoError(t, err)
	var rev int64
	var pg *pgconn.PgError
	require.ErrorAs(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&rev), &pg)
	got := shellWriterDiagnostic{pg.Code, pg.Message, pg.Detail, pg.Hint, pg.ConstraintName}
	require.Equal(t, shellWriterDiagnostic{sqlState: "42501", message: reason}, got)
	return got
}
