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

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const fullQueryTrue = `{"$condition":{"$boolean":true}}`
const fullQueryFalse = `{"$condition":{"$boolean":false}}`
const fullQueryNotTrue = `{"$condition":{"$not":{"$boolean":true}}}`
const fullQueryNotFalse = `{"$condition":{"$not":{"$boolean":false}}}`

func literalQueryRules() []any {
	reader := elementReadTestRule("literalQueryReader", fullQueryPath)
	masked := elementReadTestRule("literalQueryMasked", fullQueryPath, "$sme#value")
	masked["FORMULA"] = map[string]any{"$and": []any{masked["FORMULA"], queryFieldEquals("$sm#idShort", "MetadataFixture")}}
	onlyGet := elementReadTestRule("literalQueryGetOnly", "/submodels")
	nameMasked := elementReadTestRule("literalQueryMaskName", fullQueryPath, "$sm#idShort")
	return []any{reader, masked, onlyGet, nameMasked}
}

func TestProtectedFullSubmodelLiteralQuery(t *testing.T) {
	t.Parallel()
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", literalQueryRules())
	storeSubmodelFullQueryFixtures(t, f)
	relation := linkedResourceGrant(t, f, rebac.TypeSubmodel, fullQueryPrefix+"B", issuer, "literalQueryMasked")
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), relation))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkLiteralQueryParity(t, api)
		checkLiteralQueryDenials(t, api)
		checkTextQueryCursor(t, api)
	}
	require.True(t, insertGrant(t, home, relation))
	for _, api := range []environmentReadClient{standalone, environment} {
		granted := readFullSubmodelQuery(t, api, "literalQueryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), []byte(fullQueryTrue))
		require.Equal(t, []string{fullQueryPrefix + "B", fullQueryPrefix + "C"}, fullQueryResultIDs(t, granted))
		require.Equal(t, "AQID", fullQueryElement(t, granted.Result[0], "Binary")["value"])
		require.NotContains(t, fullQueryElement(t, granted.Result[1], "Binary"), "value")
		textResult := readFullSubmodelQuery(t, api, "literalQueryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), []byte(fullQuerySuffixC))
		require.Equal(t, []string{fullQueryPrefix + "C"}, fullQueryResultIDs(t, textResult))
		empty := readFullSubmodelQuery(t, api, "literalQueryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), []byte(fullQueryFalse))
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
}

func TestOrdinaryFullSubmodelLiteralQuery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	storeSubmodelFullQueryFixtures(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	rules, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": literalQueryRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=full-query-literal-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", rules),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, service), env), issue: issue}
		checkLiteralQueryParity(t, api)
	}
}

func checkLiteralQueryParity(t *testing.T, api environmentReadClient) {
	t.Helper()
	for _, body := range []string{fullQueryTrue, fullQueryNotFalse} {
		first := readFullSubmodelQuery(t, api, "literalQueryReader", "?limit=1", []byte(body))
		require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, first))
		require.Equal(t, common.EncodeString(fullQueryPrefix+"B"), first.Metadata["cursor"])
		require.Equal(t, "AQID", fullQueryElement(t, first.Result[0], "Binary")["value"])
		rest := readFullSubmodelQuery(t, api, "literalQueryReader", "?cursor="+first.Metadata["cursor"].(string), []byte(body))
		require.Equal(t, []string{fullQueryPrefix + "B", fullQueryPrefix + "C"}, fullQueryResultIDs(t, rest))
		require.Empty(t, rest.Metadata)
		masked := readFullSubmodelQuery(t, api, "literalQueryMasked", "", []byte(body))
		require.Equal(t, []string{fullQueryPrefix + "A", fullQueryPrefix + "C"}, fullQueryResultIDs(t, masked))
		require.NotContains(t, fullQueryElement(t, masked.Result[0], "Binary"), "value")
	}
	verifyLiteralQueryCallerMask(t, api)
	checkFullSubmodelTextQuery(t, api)
	checkNegatedSubmodelTextQuery(t, api)
	for _, body := range []string{fullQueryFalse, fullQueryNotTrue} {
		empty := readFullSubmodelQuery(t, api, "literalQueryReader", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), []byte(body))
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
}

const fullQuerySuffixC = `{"$condition":{"$ends-with":[{"$field":"$sm#id"},{"$strVal":"C"}]}}`

func checkFullSubmodelTextQuery(t *testing.T, api environmentReadClient) {
	t.Helper()
	const prefix = `{"$condition":{"$starts-with":[{"$field":"$sm#id"},{"$strVal":"urn:fixture:full-query:"}]}}`
	const name = `{"$condition":{"$regex":[{"$field":"$sm#idShort"},{"$strVal":"^Meta.*Fixture$"}]}}`
	const invalid = `{"$condition":{"$regex":[{"$field":"$sm#idShort"},{"$strVal":"["}]}}`
	for _, test := range []struct {
		name, actor, body string
		ids               []string
	}{
		{"prefix", "literalQueryReader", prefix, []string{fullQueryPrefix + "A", fullQueryPrefix + "B", fullQueryPrefix + "C"}},
		{"suffix", "literalQueryReader", fullQuerySuffixC, []string{fullQueryPrefix + "C"}},
		{"visible name", "literalQueryReader", name, []string{fullQueryPrefix + "A", fullQueryPrefix + "C"}},
		{"masked name", "literalQueryMaskName", name, []string{}},
		{"invalid regex", "literalQueryReader", invalid, []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			page := readFullSubmodelQuery(t, api, test.actor, "", []byte(test.body))
			require.Equal(t, test.ids, fullQueryResultIDs(t, page))
			require.Empty(t, page.Metadata)
		})
	}
}

func checkNegatedSubmodelTextQuery(t *testing.T, api environmentReadClient) {
	t.Helper()
	const inverted = `{"$condition":{"$not":{"$eq":[{"$field":"$sm#idShort"},{"$strVal":"MetadataFixture"}]}}}`
	const reversed = `{"$condition":{"$ne":[{"$strVal":"MetadataFixture"},{"$field":"$sm#idShort"}]}}`
	const pattern = `{"$condition":{"$not":{"$starts-with":[{"$field":"$sm#idShort"},{"$strVal":"Meta"}]}}}`
	for _, body := range []string{inverted, reversed, pattern} {
		visible := readFullSubmodelQuery(t, api, "literalQueryReader", "", []byte(body))
		require.Equal(t, []string{fullQueryPrefix + "B"}, fullQueryResultIDs(t, visible))
		require.Empty(t, visible.Metadata)
		masked := readFullSubmodelQuery(t, api, "literalQueryMaskName", "", []byte(body))
		require.Empty(t, masked.Result)
		require.Empty(t, masked.Metadata)
	}
}

func checkTextQueryCursor(t *testing.T, api environmentReadClient) {
	t.Helper()
	body := []byte(fullQuerySuffixC)
	readable := readFullSubmodelQuery(t, api, "literalQueryReader", "?cursor="+common.EncodeString(fullQueryPrefix+"B"), body)
	require.Equal(t, []string{fullQueryPrefix + "C"}, fullQueryResultIDs(t, readable))
	for _, suffix := range []string{"B", "missing"} {
		empty := readFullSubmodelQuery(t, api, "literalQueryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+suffix), body)
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
}

func verifyLiteralQueryCallerMask(t *testing.T, api environmentReadClient) {
	t.Helper()
	const body = `{"$condition":{"$boolean":true},"$filters":[{"$fragment":"$sme#value","$condition":{"$boolean":false}}]}`
	first := readFullSubmodelQuery(t, api, "literalQueryReader", "?limit=1", []byte(body))
	require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, first))
	require.NotContains(t, fullQueryElement(t, first.Result[0], "Binary"), "value")
	cursor := common.EncodeString(fullQueryPrefix + "B")
	require.Equal(t, cursor, first.Metadata["cursor"])
	rest := readFullSubmodelQuery(t, api, "literalQueryReader", "?cursor="+cursor, []byte(body))
	require.Equal(t, []string{fullQueryPrefix + "B", fullQueryPrefix + "C"}, fullQueryResultIDs(t, rest))
	require.NotContains(t, fullQueryElement(t, rest.Result[0], "Binary"), "value")
	require.Empty(t, rest.Metadata)
}

func checkLiteralQueryDenials(t *testing.T, api environmentReadClient) {
	t.Helper()
	for _, suffix := range []string{"B", "missing"} {
		empty := readFullSubmodelQuery(t, api, "literalQueryMasked", "?cursor="+common.EncodeString(fullQueryPrefix+suffix), []byte(fullQueryTrue))
		require.Empty(t, empty.Result)
		require.Empty(t, empty.Metadata)
	}
	empty := readFullSubmodelQuery(t, api, "literalQueryGetOnly", "", []byte(fullQueryTrue))
	require.Empty(t, empty.Result)
	require.Empty(t, empty.Metadata)
	for _, body := range []string{
		`{"$select":"id","$condition":{"$boolean":true}}`,
		`{"$condition":{"$boolean":true},"$filters":[{"$fragment":"$sme","$condition":{"$boolean":false},"$match":true}]}`,
	} {
		rejected := api.request(t, "literalQueryReader", http.MethodPost, fullQueryPath, []byte(body), "")
		require.Equal(t, http.StatusServiceUnavailable, rejected.Status, string(rejected.Body))
	}
}
