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
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const registryBulkCreatePath = "/bulk/shell-descriptors"

type registryBulkFailure struct {
	Identifier string `json:"expectedBulkFailureIdentifier"`
	ItemStatus int    `json:"expectedBulkFailureStatus"`
	Index      int    `json:"expectedBulkFailureIndex"`
}

func verifyRegistryBulkStorageBoundary(t *testing.T, f *scopeFixture) {
	t.Helper()
	var table uint32
	schema := dialect.From(goqu.S("basyx_enforcement").Table("relationship_scope")).
		Select(goqu.Cast(goqu.Func("to_regclass", goqu.Func("format", "%I.descriptor_async_job", goqu.C("schema_name"))), "oid")).
		Where(goqu.C("scope_name").Eq("alpha"))
	require.NoError(t, readRow(t, f.db, schema, &table))
	for _, role := range []string{f.reader, f.protected, f.old} {
		db := f.service(t, role, "alpha")
		var readTable, executeJob bool
		privileges := dialect.Select(goqu.Func("has_table_privilege", goqu.Cast(goqu.V(table), "oid"), "SELECT,INSERT,UPDATE,DELETE"),
			goqu.Func("has_function_privilege", "basyx_enforcement.descriptor_job()", "EXECUTE"))
		require.NoError(t, readRow(t, db, privileges, &readTable, &executeJob))
		require.False(t, readTable, role)
		require.Equal(t, role == f.old, executeJob, role)
		command := dialect.From(goqu.Func("basyx_enforcement.descriptor_job")).Select("affected")
		var affected int
		err := readRow(t, db, command, &affected)
		require.True(t, common.IsPostgresErrorCode(err, "42501"), err)
	}
}

func verifyRegistryBulkFailure(t *testing.T, client environmentReadClient, actor string, submitted testenv.HTTPResult, expected registryBulkFailure) {
	t.Helper()
	resultPath := awaitRegistryBulkResult(t, client, actor, submitted)
	result := client.request(t, actor, http.MethodGet, resultPath, nil, "")
	require.Equal(t, http.StatusBadRequest, result.Status, string(result.Body))
	var failure model.Result
	require.NoError(t, json.Unmarshal(result.Body, &failure))
	for _, message := range failure.Messages {
		if message.CorrelationID != fmt.Sprintf("bulk-item-%d", expected.Index) {
			continue
		}
		require.Equal(t, strconv.Itoa(expected.ItemStatus), message.Code)
		require.Equal(t, "Error", message.MessageType)
		if expected.Identifier != "" {
			require.True(t, strings.HasPrefix(message.Text, fmt.Sprintf("item[%d] (%s):", expected.Index, expected.Identifier)), message.Text)
		}
		return
	}
	t.Fatalf("missing bulk item failure for %s at index %d in %s", expected.Identifier, expected.Index, result.Body)
}

func awaitRegistryBulkResult(t *testing.T, client environmentReadClient, actor string, submitted testenv.HTTPResult) string {
	t.Helper()
	require.Equal(t, http.StatusAccepted, submitted.Status, string(submitted.Body))
	path := submitted.Header.Get("Location")
	require.True(t, strings.HasPrefix(path, "/bulk/status/AASR-BULK-"), path)
	transport := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var redirect string
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, client.base+path, nil)
		require.NoError(c, err)
		request.Header.Set("Authorization", "Bearer "+client.issue(actor, "environment-read", time.Now().Add(time.Hour)))
		// #nosec G107 G704 -- requests use the disposable local integration service.
		response, err := transport.Do(request)
		require.NoError(c, err)
		defer func() { _ = response.Body.Close() }()
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(c, err)
		require.Equal(c, http.StatusFound, response.StatusCode)
		redirect = response.Header.Get("Location")
	}, 5*time.Second, 25*time.Millisecond)
	require.Equal(t, strings.Replace(path, "/bulk/status/", "/bulk/result/", 1), redirect)
	return redirect
}

func verifyRegistryBulkAtomicDecisions(t *testing.T, client environmentReadClient) {
	t.Helper()
	const acceptedID = "urn:fixture:registry13:accepted-bulk"
	const deniedID = "urn:fixture:registry13:denied-bulk"
	allowed := registryBulkDocument(t, "A", acceptedID)
	denied := registryBulkDocument(t, "B", deniedID)
	existing := registryBulkDocument(t, "A", "https://example.org/A")
	batch, err := json.Marshal([]json.RawMessage{allowed, denied})
	require.NoError(t, err)
	submitted := client.request(t, "userx", http.MethodPost, registryBulkCreatePath, batch, "")
	verifyRegistryBulkFailure(t, client, "userx", submitted, registryBulkFailure{Identifier: deniedID, ItemStatus: http.StatusForbidden, Index: 1})
	batch, err = json.Marshal([]json.RawMessage{denied, existing})
	require.NoError(t, err)
	submitted = client.request(t, "userx", http.MethodPost, registryBulkCreatePath, batch, "")
	verifyRegistryBulkFailure(t, client, "userx", submitted, registryBulkFailure{Identifier: "https://example.org/A", ItemStatus: http.StatusConflict, Index: 1})
	for _, id := range []string{acceptedID, deniedID} {
		rolledBack := client.request(t, "admin", http.MethodGet, registryStockOwnerRoot+"/"+common.EncodeString(id), nil, "")
		require.Equal(t, http.StatusNotFound, rolledBack.Status, string(rolledBack.Body))
	}
	batch, err = json.Marshal([]json.RawMessage{allowed})
	require.NoError(t, err)
	rejected := client.request(t, "usera", http.MethodPost, registryBulkCreatePath, batch, "")
	require.Equal(t, http.StatusForbidden, rejected.Status, string(rejected.Body))
	require.Empty(t, rejected.Header.Get("Location"))
	submitted = client.request(t, "userx", http.MethodPost, registryBulkCreatePath, batch, "")
	path := awaitRegistryBulkResult(t, client, "userx", submitted)
	foreign := client.request(t, "usery", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusNotFound, foreign.Status, string(foreign.Body))
	anonymous := testenv.DoHTTP(t, http.MethodGet, client.base+path, nil, nil)
	require.Equal(t, http.StatusForbidden, anonymous.Status, string(anonymous.Body))
	result := client.request(t, "userx", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
	consumed := client.request(t, "userx", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusNotFound, consumed.Status, string(consumed.Body))
	stored := client.request(t, "admin", http.MethodGet, registryStockOwnerRoot+"/"+common.EncodeString(acceptedID), nil, "")
	require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
	require.JSONEq(t, string(allowed), string(stored.Body))
}

func verifyRegistryBulkReplacementAndDelete(t *testing.T, client environmentReadClient) {
	t.Helper()
	const first = "urn:fixture:registry13:replace-bulk"
	const second = "urn:fixture:registry13:create-bulk"
	seed := registryBulkDocument(t, "A", first)
	replacement := registryBulkDocument(t, "B", first)
	addition := registryBulkDocument(t, "A", second)
	create := client.request(t, "admin", http.MethodPost, registryStockOwnerRoot, seed, "")
	require.Equal(t, http.StatusCreated, create.Status, string(create.Body))

	put := submitRegistryBulkDocuments(t, client, http.MethodPut, replacement, addition)
	verifyRegistryBulkSuccess(t, client, put)
	verifyRegistryBulkStored(t, client, first, replacement)
	verifyRegistryBulkStored(t, client, second, addition)

	invalid := registryBulkDocument(t, "A", "")
	failed := submitRegistryBulkDocuments(t, client, http.MethodPut, seed, invalid)
	verifyRegistryBulkFailure(t, client, "admin", failed, registryBulkFailure{ItemStatus: http.StatusBadRequest, Index: 1})
	verifyRegistryBulkStored(t, client, first, replacement)

	const absent = "urn:fixture:registry13:missing-bulk"
	disallowed := client.request(t, "admin", http.MethodDelete, registryBulkCreatePath, []byte(`["`+first+`","`+absent+`"]`), "")
	verifyRegistryBulkFailure(t, client, "admin", disallowed, registryBulkFailure{ItemStatus: http.StatusNotFound, Index: 1, Identifier: absent})
	verifyRegistryBulkStored(t, client, first, replacement)
	deleted := client.request(t, "admin", http.MethodDelete, registryBulkCreatePath, []byte(`[" `+first+` ","`+second+`"]`), "")
	verifyRegistryBulkSuccess(t, client, deleted)
	for _, id := range []string{first, second} {
		got := client.request(t, "admin", http.MethodGet, registryStockOwnerRoot+"/"+common.EncodeString(id), nil, "")
		require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
	}
}

func submitRegistryBulkDocuments(t *testing.T, client environmentReadClient, method string, documents ...json.RawMessage) testenv.HTTPResult {
	t.Helper()
	body, err := json.Marshal(documents)
	require.NoError(t, err)
	return client.request(t, "admin", method, registryBulkCreatePath, body, "")
}

func verifyRegistryBulkSuccess(t *testing.T, client environmentReadClient, submitted testenv.HTTPResult) {
	t.Helper()
	path := awaitRegistryBulkResult(t, client, "admin", submitted)
	result := client.request(t, "admin", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
}

func verifyRegistryBulkStored(t *testing.T, client environmentReadClient, id string, document json.RawMessage) {
	t.Helper()
	path := registryStockOwnerRoot + "/" + common.EncodeString(id)
	got := client.request(t, "admin", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	require.JSONEq(t, string(document), string(got.Body))
}

func registryBulkDocument(t *testing.T, suffix, id string) json.RawMessage {
	t.Helper()
	raw := readRegistryOwnerMaskFixture(t, registryStockOwnerArchive+"postBody/simple_aas_"+suffix+".json")
	var document map[string]any
	require.NoError(t, json.Unmarshal(raw, &document))
	document["id"] = id
	body, err := json.Marshal(document)
	require.NoError(t, err)
	return body
}
