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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const shellAssetObserver = "shellAssetObserver"

func TestScopedShellAssetInformationPutThroughOrdinaryServices(t *testing.T) {
	f, home, issuer, repository, environment, _ := directCreateProcesses(t, "aasrepositoryservice", shellAssetInformationPutRules())
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", repository}, {"environment", environment}} {
		t.Run(mount.name, func(t *testing.T) {
			id := "urn:shell:asset-put:" + mount.name
			seedShellPut(t, f, id, "before")
			t.Run("authorizations and replacement", func(t *testing.T) {
				verifyShellAssetInformationReplacement(t, f, mount.api, id)
			})
			t.Run("scoped relationship", func(t *testing.T) {
				grant := linkedResourceGrant(t, f, rebac.TypeAAS, id, issuer, "shellAssetGrant")
				grant.Relation = "editor"
				require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
				request := shellAssetInformationDocument(id, "relationship")
				require.Equal(t, http.StatusForbidden, putShellAssetInformationHTTP(t, mount.api, "shellAssetGrant", id, request, "").Status)
				require.True(t, insertGrant(t, home, grant))
				require.Equal(t, http.StatusNoContent, putShellAssetInformationHTTP(t, mount.api, "shellAssetGrant", id, request, "").Status)
			})
			t.Run("thumbnail metadata and backing", func(t *testing.T) {
				verifyShellAssetInformationThumbnail(t, f, mount.api, id, mount.name == "repository")
			})
		})
	}
}

func shellAssetInformationPutRules() []any {
	rules := []any{elementReadTestRule(shellAssetObserver, "/shells/*", ""),
		elementReadTestRule(shellAssetObserver, "/shells/*/asset-information", "")}
	for _, spec := range []struct{ actor, typ string }{
		{"shellAssetTransition", "before"}, {"shellAssetTransition", "after"}, {"shellAssetBeforeOnly", "before"},
		{"shellAssetAfterOnly", "after"}, {"shellAssetUniversal", ""},
	} {
		rule := elementReadTestRule(spec.actor, "/shells/*/asset-information", "$aas#assetInformation.specificAssetIds[]")
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
		if spec.typ != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aas#assetInformation.assetType", spec.typ)}}
		}
		rules = append(rules, rule)
	}
	return rules
}

func shellAssetInformationDocument(id, assetType string) map[string]any {
	reference := func(suffix string) map[string]any {
		return createReference("ExternalReference", referenceKey("GlobalReference", id+suffix))
	}
	external := reference(":subject")
	external["referredSemanticId"] = reference(":subject-semantic")
	return map[string]any{"assetKind": "Instance", "assetType": assetType, "globalAssetId": id + ":replacement",
		"specificAssetIds": []any{map[string]any{"name": "serial", "value": "new-serial", "externalSubjectId": external,
			"semanticId": reference(":semantic"), "supplementalSemanticIds": []any{reference(":first"), reference(":second")}}}}
}

func putShellAssetInformationHTTP(t *testing.T, api environmentReadClient, actor, id string, document map[string]any, tag string) testenv.HTTPResult {
	t.Helper()
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if tag != "" {
		headers["If-Match"] = tag
	}
	return testenv.DoHTTP(t, http.MethodPut, api.base+"/shells/"+common.EncodeString(id)+"/asset-information", raw, headers)
}

func getShellAssetInformationHTTP(t *testing.T, api environmentReadClient, id string) testenv.HTTPResult {
	t.Helper()
	response := api.request(t, shellAssetObserver, http.MethodGet, "/shells/"+common.EncodeString(id)+"/asset-information", nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	require.NotEmpty(t, response.Header.Get("ETag"))
	return response
}

func verifyShellAssetInformationReplacement(t *testing.T, f *scopeFixture, api environmentReadClient, id string) {
	t.Helper()
	before := shellPutStorage(t, f.db, id)
	initial := getShellAssetInformationHTTP(t, api, id)
	tag := initial.Header.Get("ETag")
	document := shellAssetInformationDocument(id, "after")
	for _, actor := range []string{"shellAssetBeforeOnly", "shellAssetAfterOnly", shellAssetObserver} {
		response := putShellAssetInformationHTTP(t, api, actor, id, document, "")
		require.Equal(t, http.StatusForbidden, response.Status, string(response.Body))
	}
	require.Equal(t, http.StatusNotFound, putShellAssetInformationHTTP(t, api, "shellAssetUniversal", id+":missing", document, "").Status)
	require.Equal(t, http.StatusBadRequest, putShellAssetInformationHTTP(t, api, "shellAssetUniversal", id, map[string]any{"assetKind": "Instance"}, "").Status)
	require.Equal(t, http.StatusPreconditionFailed, putShellAssetInformationHTTP(t, api, "shellAssetTransition", id, document, `"stale"`).Status)
	require.Equal(t, before, shellPutStorage(t, f.db, id))
	require.Equal(t, tag, getShellAssetInformationHTTP(t, api, id).Header.Get("ETag"))

	updated := putShellAssetInformationHTTP(t, api, "shellAssetTransition", id, document, tag)
	require.Equal(t, http.StatusNoContent, updated.Status, string(updated.Body))
	require.Empty(t, updated.Body)
	require.Empty(t, updated.Header.Get("ETag"))
	after := shellPutStorage(t, f.db, id)
	require.Greater(t, after.revision, before.revision)
	before.revision, before.assetType = after.revision, "after"
	require.Equal(t, before, after)

	fresh := getShellAssetInformationHTTP(t, api, id)
	require.NotEqual(t, tag, fresh.Header.Get("ETag"))
	want, err := json.Marshal(document)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(fresh.Body))
	noOp := putShellAssetInformationHTTP(t, api, "shellAssetTransition", id, document, fresh.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, noOp.Status, string(noOp.Body))
	require.Equal(t, after, shellPutStorage(t, f.db, id))
	require.Equal(t, fresh.Header.Get("ETag"), getShellAssetInformationHTTP(t, api, id).Header.Get("ETag"))
}

func verifyShellAssetInformationThumbnail(t *testing.T, f *scopeFixture, api environmentReadClient, id string, managed bool) {
	t.Helper()
	path, owner, oid := seedShellAssetInformationThumbnail(t, f, id, managed)
	next := shellAssetInformationDocument(id, "thumbnail")
	next["defaultThumbnail"] = map[string]any{"path": "/aasx/files/unknown/thumbnail.png"}
	require.Equal(t, http.StatusBadRequest, putShellAssetInformationHTTP(t, api, "shellAssetUniversal", id, next, "").Status)
	next["defaultThumbnail"] = map[string]any{"path": path, "contentType": "image/gif"}
	require.Equal(t, http.StatusNoContent, putShellAssetInformationHTTP(t, api, "shellAssetUniversal", id, next, "").Status)
	var exists bool
	metadata := dialect.From("pg_catalog.pg_largeobject_metadata").Where(goqu.Cast(goqu.C("oid"), "bigint").Eq(oid))
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.L("EXISTS ?", metadata)), &exists))
	require.True(t, exists)
	var name string
	require.NoError(t, readRow(t, f.db, dialect.From("thumbnail_file_element").Select("file_name").Where(goqu.C("id").Eq(owner)), &name))
	require.Equal(t, "thumbnail.png", name)

	delete(next, "assetType")
	delete(next, "specificAssetIds")
	delete(next, "defaultThumbnail")
	response := putShellAssetInformationHTTP(t, api, "shellAssetUniversal", id, next, "")
	require.Equal(t, http.StatusNoContent, response.Status, string(response.Body))
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.L("EXISTS ?", metadata)), &exists))
	require.False(t, exists)
	want, err := json.Marshal(next)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(getShellAssetInformationHTTP(t, api, id).Body))
}

func seedShellAssetInformationThumbnail(t *testing.T, f *scopeFixture, id string, managed bool) (string, int64, int64) {
	t.Helper()
	var owner, oid int64
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(id)), &owner))
	path := "thumbnail.png"
	execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_element").Rows(goqu.Record{
		"id": owner, "value": path, "file_name": "thumbnail.png", "content_type": "image/png",
	}))
	if !managed {
		execDiscoveryDeleteFixture(t, f.db, dialect.Insert("thumbnail_file_data").Rows(goqu.Record{
			"id": owner, "file_oid": goqu.Func("lo_from_bytea", 0, []byte(id)),
		}))
		require.NoError(t, readRow(t, f.db, dialect.From("thumbnail_file_data").Select(goqu.Cast(goqu.C("file_oid"), "bigint")).Where(goqu.C("id").Eq(owner)), &oid))
		return path, owner, oid
	}
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	ref, err := binarycontent.StoreReferenceTx(t.Context(), tx, strings.NewReader(id), binarycontent.TableThumbnailReference, "thumbnail_element_id", owner, "thumbnail.png")
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	path = ref.ManagedPath()
	update := dialect.Update("thumbnail_file_element").Set(goqu.Record{"value": path}).Where(goqu.C("id").Eq(owner))
	query, args, err := update.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	return path, owner, ref.Content.OID
}
