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
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const shellPutRead = "shellPutObserver"

func TestScopedShellPutThroughOrdinaryServices(t *testing.T) {
	f, _, issuer, repository, environment, key := directCreateProcesses(t, "aasrepositoryservice", shellPutTestRules())
	for _, fixture := range []struct {
		name string
		api  environmentReadClient
	}{{"Repository", repository}, {"Environment", environment}} {
		t.Run(fixture.name, func(t *testing.T) {
			t.Run("transition and no-op", func(t *testing.T) {
				verifyShellPutTransition(t, f, fixture.api, fixture.name)
			})
			t.Run("denied states", func(t *testing.T) {
				verifyShellPutStateDenials(t, f, fixture.api, fixture.name)
			})
			t.Run("creation and owner replacement", func(t *testing.T) {
				verifyShellPutCreate(t, f, fixture.api, fixture.name, issuer)
			})
		})
	}
	t.Run("revision race", func(t *testing.T) { verifyShellPutRevisionRace(t, f, repository, environment) })
	t.Run("request binding", func(t *testing.T) { verifyShellPutBinding(t, f, issuer, key) })
}

func shellPutTestRules() []any {
	rules := []any{elementReadTestRule(shellPutRead, "/shells/*/$reference")}
	for _, test := range []struct {
		actor, assetType string
		rights           []string
	}{
		{"shellPutEditor", "editor-allowed", []string{"CREATE", "UPDATE"}},
		{"shellPutTransition", "editor-a", []string{"UPDATE"}},
		{"shellPutTransition", "editor-b", []string{"UPDATE"}},
	} {
		rule := elementReadTestRule(test.actor, "/shells/*")
		rule["ACL"].(map[string]any)["RIGHTS"] = test.rights
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aas#assetInformation.assetType", test.assetType)}}
		rules = append(rules, rule)
	}
	return rules
}

func shellPutDocument(id, name, assetType string) map[string]any {
	return map[string]any{"modelType": "AssetAdministrationShell", "id": id, "idShort": name,
		"assetInformation": map[string]any{"assetKind": "Instance", "assetType": assetType, "globalAssetId": id + ":asset",
			"specificAssetIds": []any{map[string]any{"name": "customerPartId", "value": "part"}}},
		"submodels": []any{createReference("ModelReference", referenceKey("Submodel", "urn:shell:put:target"))}}
}

func seedShellPut(t *testing.T, f *scopeFixture, id, kind string) {
	t.Helper()
	var document map[string]any
	require.NoError(t, json.Unmarshal(shellPutJSON(t, id, "Before", kind), &document))
	shell, err := jsonization.AssetAdministrationShellFromJsonable(document)
	require.NoError(t, err)
	persistShellFixture(t, f, shell)
}

type storedShellPut struct {
	physicalShell, physicalReference, physicalAsset, revision int64
	identity, name, assetType, creator                        string
}

func shellPutStorage(t *testing.T, db *sql.DB, id string) storedShellPut {
	t.Helper()
	q := dialect.From(goqu.T("aas").As("a")).
		Join(goqu.T("aas_payload").As("p"), goqu.On(goqu.I("p.aas_id").Eq(goqu.I("a.id")))).
		Join(goqu.T("asset_information").As("ai"), goqu.On(goqu.I("ai.asset_information_id").Eq(goqu.I("a.id")))).
		Join(goqu.T("specific_asset_id").As("sa"), goqu.On(goqu.I("sa.asset_information_id").Eq(goqu.I("a.id")))).
		Join(goqu.T("aas_submodel_reference").As("refs"), goqu.On(goqu.I("refs.aas_id").Eq(goqu.I("a.id")))).
		LeftJoin(goqu.T("resource_revision").As("revision"), goqu.On(goqu.I("revision.kind").Eq("aas"), goqu.I("revision.identifier").Eq(goqu.I("a.aas_id")))).
		Select(goqu.I("a.id"), goqu.I("refs.id"), goqu.I("sa.id"), goqu.COALESCE(goqu.I("revision.revision"), 0),
			goqu.I("a.auth_uuid"), goqu.I("a.id_short"), goqu.I("ai.asset_type"),
			goqu.COALESCE(goqu.L("? #>> '{creator,keys,0,value}'", goqu.I("p.administrative_information_payload")), "")).
		Where(goqu.I("a.aas_id").Eq(id))
	var state storedShellPut
	require.NoError(t, readRow(t, db, q, &state.physicalShell, &state.physicalReference, &state.physicalAsset, &state.revision, &state.identity, &state.name, &state.assetType, &state.creator))
	return state
}

func sendShellPut(t *testing.T, api environmentReadClient, actor, id string, raw []byte, validator string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if validator != "" {
		headers["If-Match"] = validator
	}
	return testenv.DoHTTP(t, http.MethodPut, api.base+"/shells/"+common.EncodeString(id), raw, headers)
}

func shellPutJSON(t *testing.T, id, name, kind string) []byte {
	t.Helper()
	raw, err := json.Marshal(shellPutDocument(id, name, kind))
	require.NoError(t, err)
	return raw
}

func shellPutReadTag(t *testing.T, api environmentReadClient, id string) string {
	t.Helper()
	response := api.request(t, shellPutRead, http.MethodGet, "/shells/"+common.EncodeString(id)+"/$reference", nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	return tag
}

func verifyShellPutTransition(t *testing.T, f *scopeFixture, api environmentReadClient, suffix string) {
	t.Helper()
	id := "urn:shell:put:transition:" + suffix
	seedShellPut(t, f, id, "editor-a")
	before := shellPutStorage(t, f.db, id)
	tag := shellPutReadTag(t, api, id)
	document := shellPutJSON(t, id, "After", "editor-b")
	response := sendShellPut(t, api, "shellPutTransition", id, document, tag)
	require.Equal(t, http.StatusNoContent, response.Status, string(response.Body))
	require.Empty(t, response.Body)
	require.Empty(t, response.Header.Get("ETag"))
	after := shellPutStorage(t, f.db, id)
	require.Greater(t, after.revision, before.revision)
	before.name, before.assetType, before.revision = "After", "editor-b", after.revision
	require.Equal(t, before, after)
	fresh := shellPutReadTag(t, api, id)
	require.NotEqual(t, fresh, tag)
	matchedNoOp := sendShellPut(t, api, "shellPutTransition", id, document, fresh)
	require.Equal(t, http.StatusNoContent, matchedNoOp.Status, string(matchedNoOp.Body))
	require.Equal(t, after, shellPutStorage(t, f.db, id))
}

func verifyShellPutStateDenials(t *testing.T, f *scopeFixture, api environmentReadClient, suffix string) {
	t.Helper()
	for _, test := range []struct{ name, stored, proposed, reason string }{
		{"stored", "editor-denied", "editor-allowed", "existing AAS is not accessible"},
		{"proposed", "editor-allowed", "editor-denied", "written AAS is not accessible"},
	} {
		id := "urn:shell:put:" + test.name + ":" + suffix
		seedShellPut(t, f, id, test.stored)
		before := shellPutStorage(t, f.db, id)
		tag := shellPutReadTag(t, api, id)
		response := sendShellPut(t, api, "shellPutEditor", id, shellPutJSON(t, id, "After", test.proposed), "")
		require.Equal(t, http.StatusForbidden, response.Status, string(response.Body))
		require.Contains(t, string(response.Body), test.reason)
		require.Equal(t, before, shellPutStorage(t, f.db, id))
		require.Equal(t, tag, shellPutReadTag(t, api, id))
	}
}

func verifyShellPutCreate(t *testing.T, f *scopeFixture, api environmentReadClient, suffix, issuer string) {
	t.Helper()
	id := "urn:shell:put:create:" + suffix
	require.Equal(t, http.StatusForbidden, sendShellPut(t, api, "shellPutEditor", id, shellPutJSON(t, id, "Before", "editor-denied"), "").Status)
	require.Zero(t, shellCreateRowCount(t, f.db, id))
	result := sendShellPut(t, api, "shellPutEditor", id, shellPutJSON(t, id, "Created", "editor-allowed"), "")
	require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
	require.NotEmpty(t, result.Header.Get("Location"))
	require.Empty(t, result.Header.Get("ETag"))
	created := shellPutStorage(t, f.db, id)
	require.Equal(t, "editor-allowed", created.assetType)
	wantCreator := issuer + "|shellPutEditor"
	require.Equal(t, wantCreator, created.creator)
	var response struct {
		Administration json.RawMessage
	}
	require.NoError(t, json.Unmarshal(result.Body, &response))
	creator := createReference("ExternalReference", referenceKey("GlobalReference", wantCreator))
	expected, err := json.Marshal(map[string]any{"creator": creator})
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(response.Administration))

	replacement := shellPutJSON(t, id, "Revised", "relationship-permitted")
	peer := sendShellPut(t, api, "shellPutPeer", id, replacement, "")
	require.Equal(t, http.StatusForbidden, peer.Status, string(peer.Body))
	require.Equal(t, created, shellPutStorage(t, f.db, id))
	updated := sendShellPut(t, api, "shellPutEditor", id, replacement, "")
	require.Equal(t, http.StatusNoContent, updated.Status, string(updated.Body))
	committed := shellPutStorage(t, f.db, id)
	require.Empty(t, committed.creator)
	require.Equal(t, "relationship-permitted", committed.assetType)
	require.Equal(t, created.identity, committed.identity)
}

func verifyShellPutRevisionRace(t *testing.T, f *scopeFixture, first, second environmentReadClient) {
	t.Helper()
	const id = "urn:shell:put:revision-race"
	seedShellPut(t, f, id, "editor-allowed")
	tag := shellPutReadTag(t, first, id)
	left := shellPutJSON(t, id, "Left", "editor-allowed")
	right := shellPutJSON(t, id, "Right", "editor-allowed")
	replies := make(chan int, 2)
	var tasks sync.WaitGroup
	tasks.Go(func() { replies <- sendShellPut(t, first, "shellPutEditor", id, left, tag).Status })
	tasks.Go(func() { replies <- sendShellPut(t, second, "shellPutEditor", id, right, tag).Status })
	tasks.Wait()
	close(replies)
	var codes []int
	for status := range replies {
		codes = append(codes, status)
	}
	slices.Sort(codes)
	require.Equal(t, []int{http.StatusNoContent, http.StatusPreconditionFailed}, codes)
	require.NotEqual(t, tag, shellPutReadTag(t, first, id))
}

func verifyShellPutBinding(t *testing.T, f *scopeFixture, issuer string, key []byte) {
	t.Helper()
	const id = "urn:shell:put:binding"
	seedShellPut(t, f, id, "editor-allowed")
	before := shellPutStorage(t, f.db, id)
	raw := shellPutJSON(t, id, "After", "editor-allowed")
	hash := sha256.Sum256(raw)
	writer, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	q := dialect.Select(goqu.Func("has_function_privilege", f.old, "basyx_enforcement.lock_shell_put(jsonb,bigint,jsonb,boolean)", "EXECUTE"),
		goqu.Func("has_function_privilege", f.old, "basyx_enforcement.put_shell(text,boolean,boolean)", "EXECUTE"))
	var internal, operation bool
	require.NoError(t, readRow(t, f.db, q, &internal, &operation))
	require.False(t, internal)
	require.True(t, operation)
	for _, invalid := range []struct{ field, value string }{{"scope", "beta"}, {"mutationHash", "wrong"}, {"identifier", id + ":wrong"}} {
		tx, err := writer.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		req := map[string]any{"method": "PUT", "scope": "alpha", "path": "/shells/" + common.EncodeString(id), "identifier": id,
			"elementPath": "", "mutationHash": hex.EncodeToString(hash[:]), "subjectKeys": []string{},
			"claims": map[string]string{"iss": issuer, "sub": "shellPutEditor"}}
		req[invalid.field] = invalid.value
		bindReadTestEnvelope(t, tx, key, req)
		statement, args, err := dialect.From(goqu.Func("basyx_enforcement.put_shell", string(raw), true, nil)).Select("current_revision").Prepared(true).ToSQL()
		require.NoError(t, err)
		var written int64
		err = tx.QueryRowContext(t.Context(), statement, args...).Scan(&written)
		require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", invalid.field, err)
		require.NoError(t, tx.Rollback())
	}
	require.Equal(t, before, shellPutStorage(t, f.db, id))
}
