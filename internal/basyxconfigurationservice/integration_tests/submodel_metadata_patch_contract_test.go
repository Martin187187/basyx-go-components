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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func scalarSubmodelMetadataRules() []any {
	write := elementReadTestRule("writer", "/submodels/*/$metadata", "$sm#idShort")
	write["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
	write["FORMULA"] = map[string]any{"$and": []any{
		write["FORMULA"],
		map[string]any{"$or": []any{queryFieldEquals("$sm#idShort", "Initial"), queryFieldEquals("$sm#idShort", "Accepted")}},
	}}
	write["OBJECTS"] = []any{
		map[string]any{"ROUTE": "/submodels/*/$metadata"}, map[string]any{"ROUTE": "/submodels/*/$value"},
		map[string]any{"ROUTE": "/submodels/*/submodel-elements/*/$value"},
	}
	return []any{write, elementReadTestRule("reader", "/submodels/*")}
}

func TestProtectedScalarSubmodelMetadataPatch(t *testing.T) {
	t.Parallel()
	issuer, issue := recorderTestIdentity(t)
	f, _, _, repo, environment, _ := directCreateProcessesWithIdentity(
		t, "submodelrepositoryservice", scalarSubmodelMetadataRules(), issuer, issue, "SERVER_STRICTVERIFICATION=off")
	checkScalarMetadataMounts(t, f, repo, environment)
}

func TestOrdinaryScalarSubmodelMetadataPatch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": scalarSubmodelMetadataRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "SERVER_STRICTVERIFICATION=off", "ABAC_POLICY_SCOPE=scalar-submodel-metadata", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	repo := environmentReadClient{base: startPolicyService(t, processBinary(t, "submodelrepositoryservice"), env), issue: issue}
	environment := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	checkScalarMetadataMounts(t, f, repo, environment)
}

func checkScalarMetadataMounts(t *testing.T, f *scopeFixture, repo, environment environmentReadClient) {
	t.Helper()
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"standalone", repo}, {"environment", environment}} {
		t.Run(mount.name, func(t *testing.T) {
			id := "urn:fixture:scalar-metadata-patch:" + mount.name
			seedScalarMetadataSubmodel(t, f, id, "Initial")
			seedScalarMetadataSubmodel(t, f, id+":hidden", "Outside")
			checkScalarMetadataPatch(t, f, mount.api, id)
			checkTypedSubmodelValuePatch(t, mount.api, "/submodels/"+common.EncodeString(id)+"/$value")
			checkAddressedPropertyValuePatch(t, mount.api, "/submodels/"+common.EncodeString(id)+"/submodel-elements")
		})
	}
}

func seedScalarMetadataSubmodel(t *testing.T, f *scopeFixture, id, name string) {
	t.Helper()
	sm := types.NewSubmodel(id)
	sm.SetIDShort(&name)
	sm.SetDescription([]types.ILangStringTextType{types.NewLangStringTextType("en", "Retained")})
	short, value := "Reading", "unchanged"
	property := types.NewProperty(types.DataTypeDefXSDString)
	property.SetIDShort(&short)
	property.SetValue(&value)
	flag, initial := "Switch", "false"
	switchProperty := types.NewProperty(types.DataTypeDefXSDBoolean)
	switchProperty.SetIDShort(&flag)
	switchProperty.SetValue(&initial)
	sm.SetSubmodelElements([]types.ISubmodelElement{property, switchProperty})
	storeMetadataFixture(t, f, sm)
}

func checkScalarMetadataPatch(t *testing.T, f *scopeFixture, api environmentReadClient, id string) {
	t.Helper()
	base := "/submodels/" + common.EncodeString(id)
	rawBefore := api.request(t, "reader", http.MethodGet, base+"/$metadata", nil, "")
	require.Equal(t, http.StatusOK, rawBefore.Status, string(rawBefore.Body))
	previous, _ := testenv.ResourceRevision(t, f.db, "submodel", id)
	rejected := patchScalarMetadata(t, api, id, map[string]any{"idShort": "Outside"}, "")
	require.Equal(t, http.StatusForbidden, rejected.Status, string(rejected.Body))
	stale := patchScalarMetadata(t, api, id, map[string]any{"idShort": "Accepted"}, `"old"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	for _, suffix := range []string{":missing", ":hidden"} {
		missing := patchScalarMetadata(t, api, id+suffix, map[string]any{"category": "never"}, "")
		require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
		require.Empty(t, missing.Header.Get("ETag"))
	}
	unchanged := api.request(t, "reader", http.MethodGet, base+"/$metadata", nil, "")
	require.JSONEq(t, string(rawBefore.Body), string(unchanged.Body))
	require.Equal(t, rawBefore.Header.Get("ETag"), unchanged.Header.Get("ETag"))

	match := conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodel, id), previous)
	done := patchScalarMetadata(t, api, id, map[string]any{"idShort": "Accepted", "category": "NEW", "kind": "Template"}, match)
	require.Equal(t, http.StatusNoContent, done.Status, string(done.Body))
	current, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	require.Greater(t, current, previous)
	require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodel, id), current), done.Header.Get("ETag"))
	checkScalarMetadataResult(t, api, base)
}

func patchScalarMetadata(t *testing.T, api environmentReadClient, id string, values map[string]any, match string) testenv.HTTPResult {
	t.Helper()
	values["id"], values["modelType"] = id, "Submodel"
	body, err := json.Marshal(values)
	require.NoError(t, err)
	return patchScalarFixture(t, api, "/submodels/"+common.EncodeString(id)+"/$metadata", body, match)
}

func patchScalarFixture(t *testing.T, api environmentReadClient, path string, body []byte, match string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue("writer", "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	return testenv.DoHTTP(t, http.MethodPatch, api.base+path, body, headers)
}

func checkScalarMetadataResult(t *testing.T, api environmentReadClient, base string) {
	t.Helper()
	metadata := api.request(t, "reader", http.MethodGet, base+"/$metadata", nil, "")
	require.Equal(t, http.StatusOK, metadata.Status, string(metadata.Body))
	require.Contains(t, string(metadata.Body), `"idShort":"Accepted"`)
	require.Contains(t, string(metadata.Body), `"category":"NEW"`)
	require.Contains(t, string(metadata.Body), `"kind":"Template"`)
	require.Contains(t, string(metadata.Body), `"text":"Retained"`)
	values := api.request(t, "reader", http.MethodGet, base+"/$value", nil, "")
	require.Equal(t, http.StatusOK, values.Status, string(values.Body))
	require.JSONEq(t, `{"Reading":"unchanged","Switch":false}`, string(values.Body))
}

func checkTypedSubmodelValuePatch(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	malformed := api.request(t, "writer", http.MethodPatch, path, []byte(`{"Reading":"discarded","Switch":"invalid"}`), "")
	require.Equal(t, http.StatusBadRequest, malformed.Status, string(malformed.Body))
	unchanged := api.request(t, "reader", http.MethodGet, path, nil, "")
	require.JSONEq(t, `{"Reading":"unchanged","Switch":false}`, string(unchanged.Body))

	stale := patchScalarFixture(t, api, path, []byte(`{"Reading":"discarded","Switch":true}`), `"old"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	boolean := api.request(t, "writer", http.MethodPatch, path, []byte(`{"Reading":"changed","Switch":true}`), "")
	require.Equal(t, http.StatusNoContent, boolean.Status, string(boolean.Body))
	require.NotEmpty(t, boolean.Header.Get("ETag"))
	changed := api.request(t, "reader", http.MethodGet, path, nil, "")
	require.JSONEq(t, `{"Reading":"changed","Switch":true}`, string(changed.Body))
	lexical := api.request(t, "writer", http.MethodPatch, path, []byte(`{"Switch":"0"}`), "")
	require.Equal(t, http.StatusNoContent, lexical.Status, string(lexical.Body))
	changed = api.request(t, "reader", http.MethodGet, path, nil, "")
	require.JSONEq(t, `{"Reading":"changed","Switch":false}`, string(changed.Body))
}

func checkAddressedPropertyValuePatch(t *testing.T, api environmentReadClient, elementsPath string) {
	t.Helper()
	propertyPath := elementsPath + "/Switch/$value"
	patch := api.request(t, "writer", http.MethodPatch, propertyPath, []byte(`true`), "")
	require.Equal(t, http.StatusNoContent, patch.Status, string(patch.Body))
	require.NotEmpty(t, patch.Header.Get("ETag"))
	value := api.request(t, "reader", http.MethodGet, propertyPath, nil, "")
	require.Equal(t, http.StatusOK, value.Status, string(value.Body))
	require.JSONEq(t, `true`, string(value.Body))
	missing := api.request(t, "writer", http.MethodPatch, elementsPath+"/Missing/$value", []byte(`true`), "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
}
