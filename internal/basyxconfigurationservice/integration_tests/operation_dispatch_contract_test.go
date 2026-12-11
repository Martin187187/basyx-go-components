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
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const dispatchModel = "urn:fixture:operation-dispatch"
const dispatchShell = "urn:fixture:operation-host"

func TestProtectedOperationDispatchThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	var calls atomic.Int64
	delegate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.Copy(w, r.Body)
	}))
	t.Cleanup(delegate.Close)
	seedDispatchModel(t, f, delegate.URL)
	policy := dispatchFixturePolicy(t)
	host := strings.TrimPrefix(delegate.URL, "http://")
	_, home, _, standalone, environment, _ := startDirectCreateProcesses(t, f, "aasrepositoryservice", policy, issuer, issue,
		"SMREPO_DELEGATION_TRUSTED_HOSTS="+host)
	path := "/submodels/" + common.EncodeString(dispatchModel) + "/submodel-elements/invokeEcho/invoke"
	linked := "/shells/" + common.EncodeString(dispatchShell) + path
	editor := linkedResourceGrant(t, f, rebac.TypeSubmodel, dispatchModel, issuer, "delegatedExecutor")
	editor.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, home, editor))
	executor := editor
	executor.Relation = rebac.RelationExecutor
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), executor))
	for _, route := range []struct {
		api  environmentReadClient
		path string
	}{{standalone, linked}, {environment, linked}, {environment, path}} {
		require.Equal(t, http.StatusForbidden, dispatchFixtureRequest(t, route.api, route.path, "delegatedExecutor", "").Status)
	}
	require.Zero(t, calls.Load())
	require.True(t, insertGrant(t, home, executor))
	for _, route := range []struct {
		api  environmentReadClient
		path string
	}{{standalone, linked}, {environment, linked}, {environment, path}} {
		stale := dispatchFixtureRequest(t, route.api, route.path, "delegatedExecutor", `"old"`)
		require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
		for _, actor := range []string{"claimInvoker", "delegatedExecutor"} {
			ok := dispatchFixtureRequest(t, route.api, route.path, actor, "*")
			require.Equal(t, http.StatusOK, ok.Status, string(ok.Body))
			require.Contains(t, string(ok.Body), "18446744073709551615")
			require.Empty(t, ok.Header.Get("ETag"))
		}
	}
	require.EqualValues(t, 6, calls.Load())
	verifyScopedOperationJob(t, standalone, environment, linked, path)
	require.EqualValues(t, 7, calls.Load())
}

func seedDispatchModel(t *testing.T, f *scopeFixture, targetURL string) {
	t.Helper()
	var raw map[string]any
	doc := fmt.Sprintf(`{"modelType":"Submodel","id":%q,"idShort":"Dispatch","submodelElements":[{"modelType":"Operation","idShort":"invokeEcho","qualifiers":[{"type":"invocationDelegation","valueType":"xs:string","value":%q}],"inputVariables":[{"value":{"modelType":"Property","idShort":"large","valueType":"xs:unsignedLong"}}]}]}`, dispatchModel, targetURL)
	require.NoError(t, json.Unmarshal([]byte(doc), &raw))
	sm, err := jsonization.SubmodelFromJsonable(raw)
	require.NoError(t, err)
	storeMetadataFixture(t, f, sm)
	shell := types.NewAssetAdministrationShell(dispatchShell, types.NewAssetInformation(types.AssetKindInstance))
	shell.SetSubmodels([]types.IReference{types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, dispatchModel)})})
	persistShellFixture(t, f, shell)
}

func dispatchFixturePolicy(t *testing.T) []byte {
	t.Helper()
	parent := "/shells/" + common.EncodeString(dispatchShell)
	rules := []map[string]any{elementReadTestRule("delegatedExecutor", parent), elementReadTestRule("claimInvoker", parent)}
	for _, mount := range []string{"/submodels/*/submodel-elements/*", "/shells/*/submodels/*/submodel-elements/*"} {
		for _, suffix := range []string{"/invoke/$value", "/invoke-async/$value", "/operation-status/*", "/operation-results/*"} {
			rule := elementReadTestRule("claimInvoker", mount+suffix)
			rule["ACL"].(map[string]any)["RIGHTS"] = []string{"EXECUTE"}
			rules = append(rules, rule)
		}
	}
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return policy
}

func dispatchFixtureRequest(t *testing.T, api environmentReadClient, path, actor, tag string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if tag != "" {
		headers["If-Match"] = tag
	}
	return testenv.DoHTTP(t, http.MethodPost, api.base+path+"/$value", []byte(`{"inputArguments":{"large":18446744073709551615}}`), headers)
}

func verifyScopedOperationJob(t *testing.T, standalone, environment environmentReadClient, linked, direct string) {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + standalone.issue("delegatedExecutor", "environment-read", time.Now().Add(time.Hour)),
		"Content-Type": "application/json", "If-Match": "*"}
	submission := strings.TrimSuffix(linked, "/invoke") + "/invoke-async/$value"
	accepted := testenv.DoHTTP(t, http.MethodPost, standalone.base+submission,
		[]byte(`{"inputArguments":{"large":18446744073709551615},"clientTimeoutDuration":"PT5S"}`), headers)
	require.Equal(t, http.StatusAccepted, accepted.Status, string(accepted.Body))
	location, err := url.Parse(accepted.Header.Get("Location"))
	require.NoError(t, err)
	handle := location.Path[strings.LastIndexByte(location.Path, '/')+1:]
	require.True(t, strings.HasPrefix(handle, "SMREPO-ASYNC-"), handle)
	require.Empty(t, accepted.Header.Get("ETag"))
	directPath := strings.TrimSuffix(direct, "/invoke")
	statusPath := directPath + "/operation-status/" + handle
	foreign := environment.request(t, "claimInvoker", http.MethodGet, statusPath, nil, "")
	require.Equal(t, http.StatusNotFound, foreign.Status, string(foreign.Body))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		status := readJobStatusWithoutRedirect(t, environment.base+statusPath, headers["Authorization"])
		require.Equal(c, http.StatusFound, status.Status, string(status.Body))
	}, 5*time.Second, 20*time.Millisecond)
	result := environment.request(t, "delegatedExecutor", http.MethodGet, directPath+"/operation-results/"+handle+"/$value", nil, "")
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	require.Contains(t, string(result.Body), "18446744073709551615")
	require.Empty(t, result.Header.Get("ETag"))
}
