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
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func fullQueryNameRules() []any {
	reader := elementReadTestRule("queryNameReader", fullQueryPath)
	hidden := elementReadTestRule("queryHiddenName", fullQueryPath, "$sm#idShort")
	mixedHidden := elementReadTestRule("queryMixedName", fullQueryPath, "$sm#idShort")
	mixedHidden["FORMULA"] = map[string]any{"$and": []any{mixedHidden["FORMULA"], queryFieldEquals("$sm#id", fullQueryPrefix+"A")}}
	mixedVisible := elementReadTestRule("queryMixedName", fullQueryPath)
	mixedVisible["FORMULA"] = map[string]any{"$and": []any{mixedVisible["FORMULA"], queryFieldEquals("$sm#id", fullQueryPrefix+"C")}}
	return []any{reader, hidden, mixedHidden, mixedVisible}
}

func TestProtectedFullSubmodelQueryIDShort(t *testing.T) {
	t.Parallel()
	f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "submodelrepositoryservice", fullQueryNameRules())
	storeSubmodelFullQueryFixtures(t, f)
	grant := linkedResourceGrant(t, f, rebac.TypeSubmodel, fullQueryPrefix+"A", issuer, "queryHiddenName")
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkFullSubmodelQueryIDShort(t, api)
		checkFullSubmodelQueryNameCursors(t, api)
	}
	require.True(t, insertGrant(t, home, grant))
	for _, api := range []environmentReadClient{standalone, environment} {
		selected := readFullSubmodelQuery(t, api, "queryHiddenName", "", fullQueryByName(t, "MetadataFixture"))
		require.Equal(t, []string{fullQueryPrefix + "A"}, fullQueryResultIDs(t, selected))
		require.Equal(t, "MetadataFixture", selected.Result[0]["idShort"])
	}
}

func TestOrdinaryFullSubmodelQueryIDShort(t *testing.T) {
	f := newFixture(t)
	storeSubmodelFullQueryFixtures(t, f)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	rules, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": fullQueryNameRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=full-query-idshort-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", rules),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	for _, service := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		api := environmentReadClient{base: startPolicyService(t, processBinary(t, service), env), issue: issue}
		checkFullSubmodelQueryIDShort(t, api)
	}
}

func fullQueryByName(t *testing.T, name string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"$condition": queryFieldEquals("$sm#idShort", name)})
	require.NoError(t, err)
	return payload
}

func fullQueryIDsAndName(t *testing.T, name string, suffixes ...string) []byte {
	t.Helper()
	var ids map[string]any
	require.NoError(t, json.Unmarshal(fullQueryPayload(t, suffixes...), &ids))
	payload, err := json.Marshal(map[string]any{"$condition": map[string]any{
		"$and": []any{queryFieldEquals("$sm#idShort", name), ids["$condition"]},
	}})
	require.NoError(t, err)
	return payload
}

func fullQueryResultIDs(t *testing.T, page fullPageResult) []string {
	t.Helper()
	ids := make([]string, 0, len(page.Result))
	for _, row := range page.Result {
		id, ok := row["id"].(string)
		require.True(t, ok)
		ids = append(ids, id)
	}
	return ids
}

func checkFullSubmodelQueryIDShort(t *testing.T, api environmentReadClient) {
	t.Helper()
	name := fullQueryByName(t, "MetadataFixture")
	conjunction := fullQueryIDsAndName(t, "MetadataFixture", "C", "B", "A", "A")
	for _, tc := range []struct {
		actor, query, next string
		body               []byte
		ids                []string
	}{
		{"queryNameReader", "?limit=1", "C", name, []string{"A"}},
		{"queryNameReader", "?limit=1&cursor=" + common.EncodeString(fullQueryPrefix+"B"), "", name, []string{"C"}},
		{"queryNameReader", "?limit=1&cursor=" + common.EncodeString(fullQueryPrefix+"B"), "", fullQueryIDsAndName(t, "MetadataFixture", "C"), []string{"C"}},
		{"queryNameReader", "", "", conjunction, []string{"A", "C"}},
		{"queryNameReader", "", "", fullQueryByName(t, "metadatafixture"), []string{}},
		{"queryNameReader", "", "", fullQueryIDsAndName(t, "Excluded", "A"), []string{}},
		{"queryHiddenName", "", "", name, []string{}},
		{"queryHiddenName", "", "", conjunction, []string{}},
		{"queryMixedName", "?cursor=" + common.EncodeString(fullQueryPrefix+"A"), "", name, []string{"C"}},
		{"queryMixedName", "?cursor=" + common.EncodeString(fullQueryPrefix+"A"), "", conjunction, []string{"C"}},
	} {
		result := readFullSubmodelQuery(t, api, tc.actor, tc.query, tc.body)
		ids := make([]string, 0, len(tc.ids))
		for _, suffix := range tc.ids {
			ids = append(ids, fullQueryPrefix+suffix)
		}
		require.Equal(t, ids, fullQueryResultIDs(t, result))
		if tc.next == "" {
			require.Empty(t, result.Metadata)
		} else {
			require.Equal(t, common.EncodeString(fullQueryPrefix+tc.next), result.Metadata["cursor"])
		}
	}
}

func checkFullSubmodelQueryNameCursors(t *testing.T, api environmentReadClient) {
	t.Helper()
	name := fullQueryByName(t, "MetadataFixture")
	conjunction := fullQueryIDsAndName(t, "MetadataFixture", "A", "C")
	for _, suffix := range []string{"B", "missing"} {
		query := "?cursor=" + common.EncodeString(fullQueryPrefix+suffix)
		for _, body := range [][]byte{name, conjunction} {
			page := readFullSubmodelQuery(t, api, "queryMixedName", query, body)
			require.Empty(t, page.Result)
			require.Empty(t, page.Metadata)
		}
	}
}
