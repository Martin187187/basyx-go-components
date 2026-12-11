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
	"database/sql"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const shellThumbnailManagedID = "urn:fixture:thumbnail:managed"
const shellThumbnailRemoteID = "urn:fixture:thumbnail:external"
const shellThumbnailEmptyID = "urn:fixture:thumbnail:empty"
const shellThumbnailURL = "https://example.test/thumbnail.png"

func TestShellThumbnailDownloadsThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	content := bytes.Repeat([]byte("thumbnail-bytes"), 61000)
	seedShellThumbnailDownloads(t, legacy, content)
	seedShellThumbnailDownloads(t, candidate, content)
	issuer, issue := recorderTestIdentity(t)
	read := elementReadTestRule("thumbnailReader", "/shells/*/asset-information/thumbnail")
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{read}}})
	require.NoError(t, err)
	_, local, _, shell, environment, _ := startDirectCreateProcesses(t, candidate, "aasrepositoryservice", policy, issuer, issue)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	legacyEnv := []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + legacy.url.String(), "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=ordinary-shell-thumbnail", "ABAC_POLICY_FILE_IMPORT=always", "GENERAL_AASREGISTRYINTEGRATION=false",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"aasrepositoryservice", shell}, {"aasenvironmentservice", environment}} {
		t.Run(mount.name, func(t *testing.T) {
			ref := environmentReadClient{base: startPolicyService(t, processBinary(t, mount.name), legacyEnv), issue: issue}
			verifyShellThumbnailDownloads(t, ref, mount.api, content)
		})
	}

	edge := linkedResourceGrant(t, candidate, rebac.TypeAAS, shellThumbnailManagedID, issuer, "scopedThumbnail")
	require.True(t, insertGrant(t, candidate.service(t, candidate.beta, "beta"), edge))
	path := shellThumbnailPath(shellThumbnailManagedID)
	for _, api := range []environmentReadClient{shell, environment} {
		outside := attachmentHTTP(t, api, edge.SubjectName, path, nil)
		require.Equal(t, http.StatusForbidden, outside.status)
		require.Empty(t, outside.headers.Get("ETag"))
	}
	require.True(t, insertGrant(t, local, edge))
	for _, api := range []environmentReadClient{shell, environment} {
		visible := attachmentHTTP(t, api, edge.SubjectName, path, nil)
		require.Equal(t, http.StatusOK, visible.status)
		require.Equal(t, content, visible.body)
	}
	verifyScopedThumbnailDelete(t, local, shell, environment, path, edge)
}

func seedShellThumbnailDownloads(t *testing.T, f *scopeFixture, content []byte) {
	t.Helper()
	for _, identifier := range []string{shellThumbnailManagedID, shellThumbnailRemoteID, shellThumbnailEmptyID} {
		persistShellFixture(t, f, types.NewAssetAdministrationShell(identifier, types.NewAssetInformation(types.AssetKindInstance)))
	}
	for _, entry := range []struct{ id, path string }{{shellThumbnailManagedID, "thumbnail.png"}, {shellThumbnailRemoteID, shellThumbnailURL}} {
		query := dialect.From("public.aas").Select("id", goqu.V(entry.path), goqu.V("thumbnail.png"), goqu.V("image/png")).Where(goqu.C("aas_id").Eq(entry.id))
		execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_element").Cols("id", "value", "file_name", "content_type").FromQuery(query))
	}
	query := dialect.From("public.aas").Select("id", goqu.Func("lo_from_bytea", 0, content)).Where(goqu.C("aas_id").Eq(shellThumbnailManagedID))
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_data").Cols("id", "file_oid").FromQuery(query))
}

func verifyScopedThumbnailDelete(t *testing.T, db *sql.DB, shell, peer environmentReadClient, path string, grant rebac.Grant) {
	t.Helper()
	const actorReader = "thumbnailReader"
	current := attachmentHTTP(t, shell, actorReader, path, nil)
	validator := current.headers.Get("ETag")
	require.NotEmpty(t, validator)
	denied := shell.request(t, grant.SubjectName, http.MethodDelete, path, nil, validator)
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	grant.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, db, grant))
	stale := shell.request(t, grant.SubjectName, http.MethodDelete, path, nil, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	removed := shell.request(t, grant.SubjectName, http.MethodDelete, path, nil, validator)
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	require.Empty(t, removed.Body)
	require.Empty(t, removed.Header.Get("ETag"))
	missing := attachmentHTTP(t, peer, actorReader, path, nil)
	require.Equal(t, http.StatusNotFound, missing.status, string(missing.body))
}

func shellThumbnailPath(identifier string) string {
	return "/shells/" + common.EncodeString(identifier) + "/asset-information/thumbnail"
}

func verifyShellThumbnailDownloads(t *testing.T, reference, candidate environmentReadClient, content []byte) {
	t.Helper()
	path := shellThumbnailPath(shellThumbnailManagedID)
	var tag string
	for _, api := range []environmentReadClient{reference, candidate} {
		result := attachmentHTTP(t, api, "thumbnailReader", path, nil)
		require.Equal(t, http.StatusOK, result.status)
		require.Equal(t, content, result.body)
		require.Equal(t, "image/png", result.headers.Get("Content-Type"))
		require.Equal(t, "attachment; filename=thumbnail.png", result.headers.Get("Content-Disposition"))
		current := result.headers.Get("ETag")
		require.NotEmpty(t, current)
		if tag != "" {
			require.Equal(t, tag, current)
		}
		tag = current
		conditional := attachmentHTTP(t, api, "thumbnailReader", path, map[string]string{"If-None-Match": tag})
		require.Equal(t, http.StatusNotModified, conditional.status)
		require.Empty(t, conditional.body)
		redirect := attachmentHTTP(t, api, "thumbnailReader", shellThumbnailPath(shellThumbnailRemoteID), nil)
		require.Equal(t, http.StatusFound, redirect.status)
		require.Equal(t, shellThumbnailURL, redirect.headers.Get("Location"))
		empty := attachmentHTTP(t, api, "thumbnailReader", shellThumbnailPath(shellThumbnailEmptyID), nil)
		require.Equal(t, http.StatusNotFound, empty.status)
		require.Empty(t, empty.headers.Get("ETag"))
	}
}

func TestShellThumbnailUploadsThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{legacy, candidate} {
		for _, suffix := range []string{"repository", "environment"} {
			id := "urn:fixture:thumbnail:put:" + suffix
			persistShellFixture(t, f, types.NewAssetAdministrationShell(id, types.NewAssetInformation(types.AssetKindInstance)))
		}
	}
	issuer, issue := recorderTestIdentity(t)
	policy := shellThumbnailUploadPolicy(t)
	_, local, _, shell, environment, _ := startDirectCreateProcesses(t, candidate, "aasrepositoryservice", policy, issuer, issue)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	legacyEnv := []string{"RLS_PV_ENABLED=false", "POSTGRES_DSN=" + legacy.url.String(), "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=ordinary-shell-thumbnail", "ABAC_POLICY_FILE_IMPORT=always", "GENERAL_AASREGISTRYINTEGRATION=false",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust)}
	for _, mount := range []struct {
		name, suffix string
		api          environmentReadClient
	}{{"aasrepositoryservice", "repository", shell}, {"aasenvironmentservice", "environment", environment}} {
		t.Run(mount.name, func(t *testing.T) {
			id := "urn:fixture:thumbnail:put:" + mount.suffix
			ref := environmentReadClient{base: startPolicyService(t, processBinary(t, mount.name), legacyEnv), issue: issue}
			want := exerciseThumbnailPut(t, ref, legacy.db, id)
			got := exerciseThumbnailPut(t, mount.api, candidate.db, id)
			require.Equal(t, want, got)
		})
	}
	var staged int
	stage := goqu.S("basyx_enforcement").Table("binary_upload_stage")
	require.NoError(t, readRow(t, candidate.db, dialect.From(stage).Select(goqu.COUNT("*")), &staged))
	require.Zero(t, staged)
	verifyScopedThumbnailPut(t, candidate, local, shell, environment, issuer)
}

func shellThumbnailUploadPolicy(t *testing.T) []byte {
	t.Helper()
	const path = "/shells/*/asset-information/thumbnail"
	rules := []map[string]any{elementReadTestRule("thumbnailReader", path)}
	for _, entry := range []struct{ actor, right string }{{"thumbnailCreator", "CREATE"}, {"thumbnailUpdater", "UPDATE"}} {
		rule := elementReadTestRule(entry.actor, path)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{entry.right}
		rules = append(rules, rule)
	}
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return policy
}

func putThumbnailFixture(t *testing.T, client environmentReadClient, actor, id, filename, contentType string, raw []byte, extra map[string]string) testenv.HTTPResult {
	t.Helper()
	return putAttachmentFixture(t, client, actor, shellThumbnailPath(id), filename, contentType, raw, extra)
}

func putAttachmentFixture(t *testing.T, client environmentReadClient, actor, path, filename, contentType string, raw []byte, extra map[string]string) testenv.HTTPResult {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	header := make(textproto.MIMEHeader)
	disposition := map[string]string{"name": "file"}
	if filename != "" {
		disposition["filename"] = filename
	}
	header.Set("Content-Disposition", mime.FormatMediaType("form-data", disposition))
	header.Set("Content-Type", contentType)
	part, err := form.CreatePart(header)
	require.NoError(t, err)
	_, err = part.Write(raw)
	require.NoError(t, err)
	require.NoError(t, form.Close())
	headers := map[string]string{"Content-Type": form.FormDataContentType(),
		"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	for key, value := range extra {
		headers[key] = value
	}
	return testenv.DoHTTP(t, http.MethodPut, client.base+path, body.Bytes(), headers)
}

func exerciseThumbnailPut(t *testing.T, client environmentReadClient, db *sql.DB, id string) []string {
	t.Helper()
	const creator = "thumbnailCreator"
	const updater = "thumbnailUpdater"
	media := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte("thumbnail"), 36000)...)
	put := func(actor, filename, mimeType string, raw []byte, headers map[string]string, status int) string {
		response := putThumbnailFixture(t, client, actor, id, filename, mimeType, raw, headers)
		require.Equal(t, status, response.Status, string(response.Body))
		return response.Header.Get("ETag")
	}
	put(updater, "preview.jpg", "image/jpeg", media, nil, http.StatusForbidden)
	first := put(creator, "preview.jpg", "image/jpeg", media, map[string]string{"If-None-Match": "*"}, http.StatusNoContent)
	show := attachmentHTTP(t, client, "thumbnailReader", shellThumbnailPath(id), nil)
	require.Equal(t, http.StatusOK, show.status)
	require.Equal(t, media, show.body)
	require.Equal(t, "image/jpeg", show.headers.Get("Content-Type"))
	require.Equal(t, "attachment; filename=preview.jpg", show.headers.Get("Content-Disposition"))
	before := thumbnailFixtureOID(t, db, id)
	count := rowCount(t, db, "pg_largeobject_metadata")
	put(updater, "stale.txt", "text/plain", []byte("rollback"), map[string]string{"If-Match": "\"stale\""}, http.StatusPreconditionFailed)
	require.Equal(t, before, thumbnailFixtureOID(t, db, id))
	require.Equal(t, count, rowCount(t, db, "pg_largeobject_metadata"))
	replacement := []byte("replacement for " + id)
	second := put(updater, "", "text/plain", replacement, map[string]string{"If-Match": show.headers.Get("ETag")}, http.StatusNoContent)
	after := attachmentHTTP(t, client, "thumbnailReader", shellThumbnailPath(id), nil)
	require.Equal(t, http.StatusOK, after.status)
	require.Equal(t, replacement, after.body)
	require.Equal(t, "image/jpeg", after.headers.Get("Content-Type"))
	require.Equal(t, "attachment; filename=preview.jpg", after.headers.Get("Content-Disposition"))
	require.NotEqual(t, show.headers.Get("ETag"), after.headers.Get("ETag"))
	require.Equal(t, count, rowCount(t, db, "pg_largeobject_metadata"))
	var obsolete bool
	require.NoError(t, readRow(t, db, dialect.Select(goqu.Exists(dialect.From("pg_largeobject_metadata").Where(goqu.C("oid").Eq(before)))), &obsolete))
	require.False(t, obsolete)
	return []string{first, show.headers.Get("ETag"), second, after.headers.Get("ETag")}
}

func thumbnailFixtureOID(t *testing.T, db *sql.DB, id string) int64 {
	t.Helper()
	query := dialect.From(goqu.T("aas").As("a")).
		Join(goqu.T("thumbnail_binary_reference").As("r"), goqu.On(goqu.I("r.thumbnail_element_id").Eq(goqu.I("a.id")))).
		Join(goqu.T("binary_content").As("c"), goqu.On(goqu.I("c.id").Eq(goqu.I("r.binary_content_id")))).
		Where(goqu.I("a.aas_id").Eq(id)).Select(goqu.I("c.file_oid"))
	var oid int64
	require.NoError(t, readRow(t, db, query, &oid))
	return oid
}

func verifyScopedThumbnailPut(t *testing.T, f *scopeFixture, local *sql.DB, shell, environment environmentReadClient, issuer string) {
	t.Helper()
	id := "urn:fixture:thumbnail:put:repository"
	edge := linkedResourceGrant(t, f, rebac.TypeAAS, id, issuer, "scopedThumbnailPut")
	edge.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), edge))
	denied := putThumbnailFixture(t, shell, edge.SubjectName, id, "scoped.txt", "text/plain", []byte("peer scope"), nil)
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.True(t, insertGrant(t, local, edge))
	accepted := putThumbnailFixture(t, environment, edge.SubjectName, id, "scoped.txt", "text/plain", []byte("local scope"), nil)
	require.Equal(t, http.StatusNoContent, accepted.Status, string(accepted.Body))
	current := attachmentHTTP(t, shell, "thumbnailReader", shellThumbnailPath(id), nil)
	require.Equal(t, http.StatusOK, current.status)
	require.Equal(t, []byte("local scope"), current.body)
}
