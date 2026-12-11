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
	"testing"
	"time"

	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const (
	stockShellEditor        = "stockShellEditor"
	stockShellWriteObserver = "stockShellWriteObserver"
	stockShellWritableType  = "editor-allowed"
	stockShellOtherType     = "editor-denied"
	stockShellSecondType    = "editor-transition"
)

var stockShellWriteCohorts = []string{"repository", "environment"}

func TestStockShellRootWritesThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	stock, editor := loadStockShellEditorRule(t)
	issuer, issue := stockShellWriterIdentity(t)
	f, _, _, repository, environment, _ := directCreateProcessesWithIdentity(t, "aasrepositoryservice",
		boundedStockShellWriteRules(t, editor), issuer, issue, "REBAC_ENABLED=false")
	legacyFixture, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, nil)
	guarded := []environmentReadClient{repository, environment}
	for index, mount := range stockShellWriteCohorts {
		t.Run(mount+" legacy", func(t *testing.T) {
			checkStockShellRootWrites(t, legacyFixture, legacy[index], "legacy-"+mount, false)
		})
		t.Run(mount+" guarded", func(t *testing.T) {
			checkStockShellRootWrites(t, f, guarded[index], "guarded-"+mount, true)
			checkStockShellIndependentRuleTransition(t, f, guarded[index], "guarded-"+mount)
		})
	}
}

func loadStockShellEditorRule(t *testing.T) ([]byte, auth.MaterializedABACRule) {
	t.Helper()
	stock, _ := loadStockShellNamePolicy(t)
	materialized, err := auth.MaterializeABACPolicy(stock, chi.NewRouter(), "")
	require.NoError(t, err)
	editor := materialized.Rules[3]
	require.ElementsMatch(t, []string{"CREATE", "UPDATE", "DELETE"}, editor.Rights)
	require.JSONEq(t, `{"$and":[{"$eq":[{"$attribute":{"CLAIM":"role"}},{"$strVal":"editor"}]},
		{"$eq":[{"$field":"$aas#assetInformation.assetType"},{"$strVal":"editor-allowed"}]}]}`, string(editor.FormulaJSON))
	return stock, editor
}

func stockShellWriterIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(subject, audience string, expiry time.Time) string {
		role := "viewer"
		switch subject {
		case stockShellEditor:
			role = "editor"
		case stockShellWriteObserver:
			role = "admin"
		}
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": expiry.Unix(),
			"role": role, "clear": 12})
	}
}

func boundedStockShellWriteRules(t *testing.T, editor auth.MaterializedABACRule) []any {
	t.Helper()
	objects := []map[string]string{{"ROUTE": "/shells"}}
	rules := []any{}
	var formula struct {
		Terms []json.RawMessage `json:"$and"`
	}
	require.NoError(t, json.Unmarshal([]byte(editor.FormulaJSON), &formula))
	require.Len(t, formula.Terms, 2)
	for _, mount := range stockShellWriteCohorts {
		cohort := "guarded-" + mount
		for _, target := range []string{"created", "writable", "excluded", "missing", "upsert", "upsert-denied", "transition"} {
			path := fullShellPath(stockShellWriteID(cohort, target))
			objects = append(objects, map[string]string{"ROUTE": path})
			rules = append(rules, elementReadTestRule(stockShellWriteObserver, path))
		}
		path := fullShellPath(stockShellWriteID(cohort, "transition"))
		other := stockShellEditorRule(editor, []map[string]string{{"ROUTE": path}}, []string{"UPDATE"})
		other["FORMULA"] = map[string]any{"$and": []any{formula.Terms[0], queryFieldEquals("$aas#assetInformation.assetType", stockShellSecondType)}}
		rules = append(rules, other)
	}
	return append(rules, stockShellEditorRule(editor, objects, editor.Rights))
}

func stockShellEditorRule(editor auth.MaterializedABACRule, objects []map[string]string, rights []string) map[string]any {
	return map[string]any{
		"ACL":     map[string]any{"ATTRIBUTES": json.RawMessage(editor.AttributesJSON), "RIGHTS": rights, "ACCESS": editor.Access},
		"OBJECTS": objects, "FORMULA": json.RawMessage(editor.FormulaJSON),
	}
}

func stockShellWriteID(cohort, target string) string {
	return "urn:fixture:stock-shell-write:" + cohort + ":" + target
}

func checkStockShellRootWrites(t *testing.T, f *scopeFixture, api environmentReadClient, cohort string, guarded bool) {
	t.Helper()
	writable, excluded := stockShellWriteID(cohort, "writable"), stockShellWriteID(cohort, "excluded")
	seedShellPut(t, f, writable, stockShellWritableType)
	seedShellPut(t, f, excluded, stockShellOtherType)
	t.Run("create", func(t *testing.T) { checkStockShellCreate(t, f, api, cohort, excluded, guarded) })
	t.Run("update", func(t *testing.T) { checkStockShellUpdate(t, f, api, writable, excluded) })
	t.Run("put create", func(t *testing.T) { checkStockShellPutCreate(t, f, api, cohort) })
	t.Run("delete", func(t *testing.T) {
		checkStockShellDelete(t, f, api, writable, excluded, stockShellWriteID(cohort, "missing"), guarded)
	})
}

func checkStockShellCreate(t *testing.T, f *scopeFixture, api environmentReadClient, cohort, excluded string, guarded bool) {
	t.Helper()
	id := stockShellWriteID(cohort, "created")
	wrong := stockShellWriteID(cohort, "proposed-denied")
	post := func(actor, target, assetType string) testenv.HTTPResult {
		t.Helper()
		doc := shellPutDocument(target, "Created", assetType)
		delete(doc, "submodels")
		delete(doc["assetInformation"].(map[string]any), "specificAssetIds")
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		response := api.request(t, actor, http.MethodPost, "/shells", raw, "")
		if response.Status == http.StatusCreated {
			require.JSONEq(t, string(raw), string(response.Body))
		}
		return response
	}
	wrongRole := post("stockShellNonEditor", id, stockShellWritableType)
	require.Equal(t, http.StatusForbidden, wrongRole.Status, string(wrongRole.Body))
	require.Zero(t, shellCreateRowCount(t, f.db, id))
	created := post(stockShellEditor, id, stockShellWritableType)
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.Equal(t, 1, shellCreateRowCount(t, f.db, id))
	duplicate := post(stockShellEditor, id, stockShellOtherType)
	require.Equal(t, http.StatusConflict, duplicate.Status, string(duplicate.Body))
	proposedState := api.request(t, stockShellWriteObserver, http.MethodGet, fullShellPath(id), nil, "")
	require.Equal(t, http.StatusOK, proposedState.Status, string(proposedState.Body))
	require.Contains(t, string(proposedState.Body), stockShellWritableType)
	before := shellPutStorage(t, f.db, excluded)
	occupied := post(stockShellEditor, excluded, stockShellWritableType)
	require.Equal(t, http.StatusForbidden, occupied.Status, string(occupied.Body))
	fresh := post(stockShellEditor, wrong, stockShellOtherType)
	require.Equal(t, http.StatusForbidden, fresh.Status, string(fresh.Body))
	require.Zero(t, shellCreateRowCount(t, f.db, wrong))
	require.Equal(t, before, shellPutStorage(t, f.db, excluded))
	if guarded {
		require.Equal(t, publicShellCreateDenial(t, fresh), publicShellCreateDenial(t, occupied))
	}
}

func stockShellReadTag(t *testing.T, api environmentReadClient, id string) string {
	t.Helper()
	response := api.request(t, stockShellWriteObserver, http.MethodGet, fullShellPath(id), nil, "")
	require.Equal(t, http.StatusOK, response.Status, string(response.Body))
	tag := response.Header.Get("ETag")
	require.NotEmpty(t, tag)
	return tag
}

func checkStockShellUpdate(t *testing.T, f *scopeFixture, api environmentReadClient, writable, excluded string) {
	t.Helper()
	for _, probe := range []struct{ id, newType string }{{writable, stockShellOtherType}, {excluded, stockShellWritableType}} {
		before := shellPutStorage(t, f.db, probe.id)
		denied := sendShellPut(t, api, stockShellEditor, probe.id, shellPutJSON(t, probe.id, "Denied", probe.newType), "")
		require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		require.Equal(t, before, shellPutStorage(t, f.db, probe.id))
	}
	before := shellPutStorage(t, f.db, writable)
	proposal := shellPutJSON(t, writable, "After", stockShellWritableType)
	tag := stockShellReadTag(t, api, writable)
	stale := sendShellPut(t, api, stockShellEditor, writable, proposal, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	require.Equal(t, before, shellPutStorage(t, f.db, writable))
	changed := sendShellPut(t, api, stockShellEditor, writable, proposal, tag)
	require.Equal(t, http.StatusNoContent, changed.Status, string(changed.Body))
	updated := shellPutStorage(t, f.db, writable)
	require.Greater(t, updated.revision, before.revision)
	before.name, before.revision = "After", updated.revision
	require.Equal(t, before, updated)
	freshTag := stockShellReadTag(t, api, writable)
	require.NotEqual(t, tag, freshTag)
	unchanged := sendShellPut(t, api, stockShellEditor, writable, proposal, freshTag)
	require.Equal(t, http.StatusNoContent, unchanged.Status, string(unchanged.Body))
	require.Equal(t, updated, shellPutStorage(t, f.db, writable))
	require.Equal(t, freshTag, stockShellReadTag(t, api, writable))
}

func checkStockShellPutCreate(t *testing.T, f *scopeFixture, api environmentReadClient, cohort string) {
	t.Helper()
	deniedID := stockShellWriteID(cohort, "upsert-denied")
	denied := sendShellPut(t, api, stockShellEditor, deniedID, shellPutJSON(t, deniedID, "Denied", stockShellOtherType), "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Zero(t, shellCreateRowCount(t, f.db, deniedID))
	id := stockShellWriteID(cohort, "upsert")
	proposal := shellPutJSON(t, id, "Created", stockShellWritableType)
	created := sendShellPut(t, api, stockShellEditor, id, proposal, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.JSONEq(t, string(proposal), string(created.Body))
	require.Equal(t, stockShellWritableType, shellPutStorage(t, f.db, id).assetType)
}

func checkStockShellDelete(t *testing.T, f *scopeFixture, api environmentReadClient, writable, excluded, missing string, guarded bool) {
	t.Helper()
	before := shellPutStorage(t, f.db, excluded)
	denied := api.request(t, stockShellEditor, http.MethodDelete, fullShellPath(excluded), nil, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Equal(t, before, shellPutStorage(t, f.db, excluded))
	absent := api.request(t, stockShellEditor, http.MethodDelete, fullShellPath(missing), nil, "")
	if guarded {
		require.Equal(t, shellDeleteDenial(t, denied), shellDeleteDenial(t, absent))
	} else {
		require.Equal(t, http.StatusNotFound, absent.Status, string(absent.Body))
	}
	tag := stockShellReadTag(t, api, writable)
	stale := api.request(t, stockShellEditor, http.MethodDelete, fullShellPath(writable), nil, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	require.Equal(t, tag, stockShellReadTag(t, api, writable))
	removed := api.request(t, stockShellEditor, http.MethodDelete, fullShellPath(writable), nil, tag)
	require.Equal(t, http.StatusNoContent, removed.Status, string(removed.Body))
	require.Empty(t, removed.Body)
	require.Empty(t, removed.Header.Get("ETag"))
	require.Zero(t, shellCreateRowCount(t, f.db, writable))
}

func checkStockShellIndependentRuleTransition(t *testing.T, f *scopeFixture, api environmentReadClient, cohort string) {
	t.Helper()
	id := stockShellWriteID(cohort, "transition")
	seedShellPut(t, f, id, stockShellWritableType)
	before := shellPutStorage(t, f.db, id)
	tag := stockShellReadTag(t, api, id)
	write := sendShellPut(t, api, stockShellEditor, id, shellPutJSON(t, id, "After", stockShellSecondType), tag)
	require.Equal(t, http.StatusNoContent, write.Status, string(write.Body))
	after := shellPutStorage(t, f.db, id)
	require.Greater(t, after.revision, before.revision)
	before.revision, before.name, before.assetType = after.revision, "After", stockShellSecondType
	require.Equal(t, before, after)
}
