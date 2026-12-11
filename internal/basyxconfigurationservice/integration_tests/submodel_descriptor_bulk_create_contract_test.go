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
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const submodelBulkPath = "/bulk/submodel-descriptors"

func descriptorBulkCreateRule(subject, route string) map[string]any {
	rule := elementReadTestRule(subject, route)
	rule["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	return rule
}

func submodelDescriptorBulkRules() []map[string]any {
	limited := descriptorBulkCreateRule("limited", submodelBulkPath)
	limited["FORMULA"] = map[string]any{"$and": []any{limited["FORMULA"], queryFieldEquals("$smdesc#idShort", "Allowed")}}
	writer := descriptorBulkCreateRule("writer", submodelBulkPath)
	writer["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE", "UPDATE", "DELETE"}
	return []map[string]any{
		writer, limited,
		descriptorBulkCreateRule("writeOnly", submodelBulkPath),
		descriptorBulkCreateRule("writer", "/bulk/shell-descriptors"),
		elementReadTestRule("writer", "/bulk/status/*"), elementReadTestRule("writer", "/bulk/result/*"),
		elementReadTestRule("limited", "/bulk/status/*"), elementReadTestRule("limited", "/bulk/result/*"),
		elementReadTestRule("peer", "/bulk/status/*"), elementReadTestRule("peer", "/bulk/result/*"),
		elementReadTestRule("writer", "/submodel-descriptors/*"),
	}
}

func TestSubmodelDescriptorBulkWritesThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	base := embeddedMutationEnvironment(t, f, issuer, "submodel-descriptor-bulk-create", submodelDescriptorBulkRules())
	env := slices.DeleteFunc(slices.Clone(base), func(entry string) bool { return strings.HasPrefix(entry, "REBAC_ENABLED=") })
	env = append(env, "REBAC_ENABLED=false", "GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false")
	for _, fixture := range []struct{ service, prefix string }{{"submodelregistryservice", "SMR-BULK"}, {"aasenvironmentservice", "AASENV-BULK"}} {
		t.Run(fixture.service, func(t *testing.T) {
			client := environmentReadClient{base: startPolicyService(t, processBinary(t, fixture.service), env), issue: issue}
			id := "urn:fixture:global-bulk:" + fixture.service
			created := submodelDescriptorBulkStart(t, client, "writer", submodelBulkPath, fixture.prefix, embeddedCreateBody(t, id, "Created"))
			require.Equal(t, http.StatusNotFound, descriptorBulkHTTPGet(t, client, "peer", created).Status)
			require.Equal(t, http.StatusNoContent, descriptorBulkResult(t, client, "writer", created).Status)
			require.EqualValues(t, 1, globalDescriptorState(t, f, id).rows)
			verifySubmodelDescriptorBulkDenials(t, f, client, id, fixture.prefix)
			verifySubmodelDescriptorBulkMutations(t, f, client, id, fixture.prefix)
			if fixture.service == "aasenvironmentservice" {
				verifySharedDescriptorBulkLookups(t, client, fixture.prefix)
			}
		})
	}
}

func verifySubmodelDescriptorBulkDenials(t *testing.T, f *scopeFixture, client environmentReadClient, id, prefix string) {
	t.Helper()
	rollback := id + ":rollback"
	denied := submodelDescriptorBulkStart(t, client, "limited", submodelBulkPath, prefix,
		embeddedCreateBody(t, rollback, "Allowed"), embeddedCreateBody(t, id+":deny", "Denied"))
	result := descriptorBulkResult(t, client, "limited", denied)
	require.Equal(t, http.StatusBadRequest, result.Status, string(result.Body))
	require.Contains(t, string(result.Body), "403 Denied: Submodel Descriptor access not allowed")
	require.Empty(t, globalDescriptorState(t, f, rollback))
	writeOnly := submodelDescriptorBulkStart(t, client, "writeOnly", submodelBulkPath, prefix, embeddedCreateBody(t, id+":write-only", "Created"))
	require.Equal(t, http.StatusForbidden, descriptorBulkHTTPGet(t, client, "writeOnly", writeOnly).Status)
}

func verifySubmodelDescriptorBulkMutations(t *testing.T, f *scopeFixture, client environmentReadClient, id, prefix string) {
	t.Helper()
	updated := embeddedCreateBody(t, id, "Updated")
	fresh := id + ":upsert"
	body, err := json.Marshal([]json.RawMessage{updated, embeddedCreateBody(t, fresh, "Created")})
	require.NoError(t, err)
	handle := descriptorBulkSubmit(t, client, "writer", http.MethodPut, submodelBulkPath, prefix, body)
	require.Equal(t, http.StatusNoContent, descriptorBulkResult(t, client, "writer", handle).Status)
	before := globalDescriptorState(t, f, id)
	require.EqualValues(t, 1, before.rows)
	require.EqualValues(t, 1, globalDescriptorState(t, f, fresh).rows)
	body, err = json.Marshal([]string{id, id + ":missing"})
	require.NoError(t, err)
	handle = descriptorBulkSubmit(t, client, "writer", http.MethodDelete, submodelBulkPath, prefix, body)
	failure := descriptorBulkResult(t, client, "writer", handle)
	require.Equal(t, http.StatusBadRequest, failure.Status, string(failure.Body))
	require.Contains(t, string(failure.Body), "404 Not Found: Submodel Descriptor not found")
	require.Equal(t, before, globalDescriptorState(t, f, id))
	body, err = json.Marshal([]string{id, fresh})
	require.NoError(t, err)
	handle = descriptorBulkSubmit(t, client, "writer", http.MethodDelete, submodelBulkPath, prefix, body)
	require.Equal(t, http.StatusNoContent, descriptorBulkResult(t, client, "writer", handle).Status)
	require.Zero(t, globalDescriptorState(t, f, id).rows)
	require.Zero(t, globalDescriptorState(t, f, fresh).rows)
}

func verifySharedDescriptorBulkLookups(t *testing.T, client environmentReadClient, prefix string) {
	t.Helper()
	var shell map[string]any
	require.NoError(t, json.Unmarshal([]byte(shellPointDocument), &shell))
	shell["id"] = "urn:fixture:global-bulk:shell"
	body, err := json.Marshal(shell)
	require.NoError(t, err)
	handle := submodelDescriptorBulkStart(t, client, "writer", "/bulk/shell-descriptors", prefix, body)
	require.Equal(t, http.StatusNoContent, descriptorBulkResult(t, client, "writer", handle).Status)
}

func submodelDescriptorBulkStart(t *testing.T, client environmentReadClient, actor, route, prefix string, documents ...[]byte) string {
	t.Helper()
	raw := make([]json.RawMessage, len(documents))
	for i, doc := range documents {
		raw[i] = doc
	}
	body, err := json.Marshal(raw)
	require.NoError(t, err)
	return descriptorBulkSubmit(t, client, actor, http.MethodPost, route, prefix, body)
}

func descriptorBulkSubmit(t *testing.T, client environmentReadClient, actor, method, route, prefix string, body []byte) string {
	t.Helper()
	response := client.request(t, actor, method, route, body, "")
	require.Equal(t, http.StatusAccepted, response.Status, string(response.Body))
	location := response.Header.Get("Location")
	require.True(t, strings.HasPrefix(location, "/bulk/status/"+prefix+"-"), location)
	return location
}

func descriptorBulkResult(t *testing.T, client environmentReadClient, actor, statusPath string) testenv.HTTPResult {
	t.Helper()
	var status testenv.HTTPResult
	require.Eventually(t, func() bool {
		status = descriptorBulkHTTPGet(t, client, actor, statusPath)
		return status.Status == http.StatusFound
	}, 5*time.Second, 25*time.Millisecond)
	location := status.Header.Get("Location")
	require.True(t, strings.HasPrefix(location, "/bulk/result/"), location)
	result := descriptorBulkHTTPGet(t, client, actor, location)
	require.Equal(t, http.StatusNotFound, descriptorBulkHTTPGet(t, client, actor, location).Status)
	return result
}

func descriptorBulkHTTPGet(t *testing.T, service environmentReadClient, actor, path string) testenv.HTTPResult {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, service.base+path, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+service.issue(actor, "environment-read", time.Now().Add(time.Hour)))
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// #nosec G704 -- The request references an ephemeral integration-test service.
	response, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return testenv.HTTPResult{Status: response.StatusCode, Header: response.Header.Clone(), Body: body}
}
