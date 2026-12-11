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

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const primaryQueryValue = "urn:test:primary:root"

func primaryQueryPolicy() []any {
	reader := elementReadTestRule("primaryReader", fullQueryPath)
	rootHidden := elementReadTestRule("primaryRootHidden", fullQueryPath, "$sm#semanticId")
	firstHidden := elementReadTestRule("primaryFirstHidden", fullQueryPath, "$sm#semanticId.keys[0]")
	splitRoot := elementReadTestRule("primarySplit", fullQueryPath, "$sm#semanticId")
	splitKey := elementReadTestRule("primarySplit", fullQueryPath, "$sm#semanticId.keys[0]")
	return []any{reader, rootHidden, firstHidden, splitRoot, splitKey}
}

func TestProtectedFullSubmodelQueryPrimaryReference(t *testing.T) {
	t.Parallel()
	f, _, _, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", primaryQueryPolicy())
	storePrimaryQueryFixtures(t, f)
	for _, api := range []environmentReadClient{standalone, environment} {
		checkPrimaryQueryParity(t, api)
		checkPrimaryQueryMasks(t, api)
		assertPrimaryQueryClosedShapes(t, api)
	}
}

func TestOrdinaryFullSubmodelQueryPrimaryReference(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	storePrimaryQueryFixtures(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	rules, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": primaryQueryPolicy()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=full-query-primary-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", rules),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, service), env), issue: issue}
		checkPrimaryQueryParity(t, api)
	}
}

func storePrimaryQueryFixtures(t *testing.T, f *scopeFixture) {
	t.Helper()
	seedRootMetadata(t, f, fullQueryPrefix+"A")
	second := metadataFixture(t, fullQueryPrefix+"B")
	keys := second["semanticId"].(map[string]any)["keys"].([]any)
	keys[0].(map[string]any)["value"] = "urn:fixture:alternate"
	keys[1].(map[string]any)["value"] = primaryQueryValue
	third := metadataFixture(t, fullQueryPrefix+"C")
	third["semanticId"] = singlePageReference(primaryQueryValue)
	for _, doc := range []map[string]any{second, third} {
		model, err := jsonization.SubmodelFromJsonable(doc)
		require.NoError(t, err)
		storeMetadataFixture(t, f, model)
	}
	storeMetadataFixture(t, f, types.NewSubmodel(fullQueryPrefix+"D"))
}

func primaryQuery(t *testing.T, field, value string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"$condition": queryFieldEquals(field, value)})
	require.NoError(t, err)
	return payload
}

func checkPrimaryQueryParity(t *testing.T, api environmentReadClient) {
	t.Helper()
	byType := primaryQuery(t, "$sm#semanticId.type", "ExternalReference")
	byKey := primaryQuery(t, "$sm#semanticId.keys[0].value", primaryQueryValue)
	bySecondKey := primaryQuery(t, "$sm#semanticId.keys[1].value", primaryQueryValue)
	for _, tc := range []struct {
		body []byte
		ids  []string
	}{
		{byType, []string{fullQueryPrefix + "C"}},
		{primaryQuery(t, "$sm#semanticId.type", "ModelReference"), []string{fullQueryPrefix + "A", fullQueryPrefix + "B"}},
		{byKey, []string{fullQueryPrefix + "A", fullQueryPrefix + "C"}},
		{bySecondKey, []string{fullQueryPrefix + "B"}},
		{primaryQuery(t, "$sm#semanticId.keys[2].value", primaryQueryValue), []string{}},
	} {
		page := readFullSubmodelQuery(t, api, "primaryReader", "", tc.body)
		require.Equal(t, tc.ids, fullQueryResultIDs(t, page))
		require.Empty(t, page.Metadata)
	}
	first := readFullSubmodelQuery(t, api, "primaryReader", "?limit=1", byKey)
	require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, first))
	require.Equal(t, common.EncodeString(fullQueryPrefix+"C"), first.Metadata["cursor"])
	outside := readFullSubmodelQuery(t, api, "primaryReader", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), byKey)
	require.Equal(t, []string{fullQueryPrefix + "C"}, fullQueryResultIDs(t, outside))
	require.Empty(t, outside.Metadata)
}

func checkPrimaryQueryMasks(t *testing.T, api environmentReadClient) {
	t.Helper()
	byKey := primaryQuery(t, "$sm#semanticId.keys[0].value", primaryQueryValue)
	for _, actor := range []string{"primaryRootHidden", "primaryFirstHidden", "primarySplit"} {
		result := readFullSubmodelQuery(t, api, actor, "", byKey)
		require.Empty(t, result.Result)
		require.Empty(t, result.Metadata)
	}
	byType := primaryQuery(t, "$sm#semanticId.type", "ExternalReference")
	require.Empty(t, readFullSubmodelQuery(t, api, "primaryRootHidden", "", byType).Result)
	hiddenByPolicy := readFullSubmodelQuery(t, api, "primaryRootHidden", "", fullQueryPayload(t, "A"))
	require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, hiddenByPolicy))
	require.NotContains(t, hiddenByPolicy.Result[0], "semanticId")
	byVisibleKey := primaryQuery(t, "$sm#semanticId.keys[1].value", "Field")
	page := readFullSubmodelQuery(t, api, "primarySplit", "", byVisibleKey)
	require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, page))
	reference, err := json.Marshal(page.Result[0]["semanticId"])
	require.NoError(t, err)
	require.NotContains(t, string(reference), primaryQueryValue)
	require.Contains(t, string(reference), "urn:test:payload:only")
	require.Contains(t, string(reference), "Field")
}

func assertPrimaryQueryClosedShapes(t *testing.T, api environmentReadClient) {
	t.Helper()
	for _, body := range []string{
		`{"$condition":{"$eq":[{"$field":"$sm#semanticId.type"},{"$strVal":"0"}]}}`,
		`{"$condition":{"$eq":[{"$field":"$sm#semanticId.keys[].value"},{"$strVal":"urn:test:primary:root"}]}}`,
		`{"$condition":{"$not":{"$eq":[{"$field":"$sm#semanticId.keys[0].value"},{"$strVal":"urn:test:primary:root"}]}}}`,
		`{"$condition":{"$ne":[{"$field":"$sm#semanticId.type"},{"$strVal":"ExternalReference"}]}}`,
	} {
		result := api.request(t, "primaryReader", http.MethodPost, fullQueryPath, []byte(body), "")
		require.Equal(t, http.StatusServiceUnavailable, result.Status, string(result.Body))
	}
}
