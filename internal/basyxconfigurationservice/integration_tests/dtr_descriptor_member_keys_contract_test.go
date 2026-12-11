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
	"os"
	"slices"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/stretchr/testify/require"
)

const rule5Public = "PUBLIC_READABLE"
const rule5Partner = "fixture-partner-a"
const rule5Peer = "fixture-partner-b"
const rule5Referred = "urn:fixture:rule5:referred"
const rule5ShippedCmd = "../../../cmd/digitaltwinregistryservice/config/access_rules/access-rules.json"
const rule5ShippedExample = "../../../examples/BaSyxDigitalTwinRegistryExample/security_env/access-rules.json"
const tractusRegistryPolicy = "../../digitaltwinregistry/tractus-x-integrationtests/docker_compose/security_env/access-rules.json"

func TestTractusDTRPolicyProjectsCompleteSubjectReferences(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedRule5DescriptorAssets(t, fixture)
	}
	_, publisher, protected, issue := wildcardDescriptorEnvironment(t, guarded)
	policy, err := os.ReadFile(tractusRegistryPolicy)
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), policy, "tractus-dtr-original")
	require.NoError(t, err)
	normal := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	bin := processBinary(t, "digitaltwinregistryservice")
	first := environmentReadClient{base: startPolicyService(t, bin, normal), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, bin, protected), issue: issue}
	checkTractusDTRSubjectReferences(t, first, second)
}

func checkTractusDTRSubjectReferences(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	path := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	for _, test := range []struct {
		actor string
		keys  []rule5AssetKeys
	}{
		{"partner", []rule5AssetKeys{{"mixed", []string{rule5Public, "sibling-key", rule5Partner}},
			{"public", []string{rule5Public}}, {"own", []string{rule5Partner}}}},
		{"empty", []rule5AssetKeys{{"mixed", nil}, {"public", nil}}},
		{"missing", []rule5AssetKeys{{"mixed", nil}, {"public", nil}}},
	} {
		t.Run(test.actor, func(t *testing.T) {
			body := pairedDescriptorScalarPayload(t, legacy, guarded, test.actor, path, true)
			assertRule5MemberKeys(t, rule5DescriptorBody(t, body), test.keys)
			body = pairedDescriptorScalarPayload(t, legacy, guarded, test.actor, "/shell-descriptors?limit=1", false)
			page := assertShellDescriptorPage(t, body, []string{wildcardDescriptorOwner}, "")
			encoded, err := json.Marshal(page[0])
			require.NoError(t, err)
			assertRule5MemberKeys(t, rule5DescriptorBody(t, encoded), test.keys)
		})
	}
}

func TestDTRRule5ProjectsOwnedMembersAndKeys(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedRule5DescriptorAssets(t, fixture)
	}
	control, publisher, protected, issue := wildcardDescriptorEnvironment(t, guarded)
	policy := rule5DescriptorFixturePolicy(t)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "dtr-rule5-member-keys")
	require.NoError(t, err)
	verifyWildcardDescriptorRejectedPolicies(t, control, publisher)
	verifyDuplicateDescriptorAssetMatch(t, publisher)
	normal := slices.Concat(protected, []string{"RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN=" + legacy.url.String()})
	for _, component := range []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"} {
		t.Run(component, func(t *testing.T) {
			binary := processBinary(t, component)
			first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
			verifyRule5DescriptorMembers(t, first, second)
			verifyRule5DescriptorClaimBoundaries(t, second)
			verifyRule5DescriptorAlternatives(t, second)
			verifyRule5DescriptorPageAndChild(t, first, second)
		})
	}
}

func rule5DescriptorFixturePolicy(t *testing.T) []byte {
	t.Helper()
	stock := readStockDTRRule5(t, rule5ShippedCmd)
	require.Equal(t, stock, readStockDTRRule5(t, rule5ShippedExample))
	main := wildcardDescriptorRule()
	main["FORMULA"], main["FILTERLIST"] = stock.formula, slices.Concat(stock.scalars, stock.matches)
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	return descriptorScalarPolicy(t, main,
		elementReadTestRule("split", owner, "$aasdesc#specificAssetIds[]"),
		elementReadTestRule("split", owner, "$aasdesc#specificAssetIds[].externalSubjectId"),
		elementReadTestRule("restored", owner))
}

func verifyDuplicateDescriptorAssetMatch(t *testing.T, publisher *abacpolicy.Repository) {
	t.Helper()
	stock := readStockDTRRule5(t, rule5ShippedCmd)
	for _, match := range stock.matches {
		rule := wildcardDescriptorRule()
		rule["FORMULA"], rule["FILTERLIST"] = stock.formula, slices.Concat(stock.scalars, []map[string]any{match, match})
		_, err := publisher.ImportPolicyAndActivate(t.Context(), descriptorScalarPolicy(t, rule), "duplicate-descriptor-match")
		require.ErrorContains(t, err, "multiple Shell descriptor MATCH conditions for one path")
	}
}

func seedRule5DescriptorAssets(t *testing.T, fixture *scopeFixture) {
	t.Helper()
	ctx := descriptors.WithAllowAASDescriptorCreatedAtOverride(common.ContextWithConfig(t.Context(), &common.Config{}))
	created := time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)
	mixed := rule5Asset("mixed", rule5Public, "sibling-key", rule5Partner)
	referred := types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, rule5Referred)})
	mixed.ExternalSubjectID().SetReferredSemanticID(referred)
	for _, owner := range []struct {
		id, label string
		assets    []types.ISpecificAssetID
	}{
		{wildcardDescriptorOwner, "OwnerA", []types.ISpecificAssetID{mixed, rule5Asset("peer", rule5Peer),
			rule5Asset("public", rule5Public), rule5Asset("own", rule5Partner), rule5Asset("numeric-key", "42"), rule5Asset("unlinked")}},
		{wildcardDescriptorOther, "OwnerB", []types.ISpecificAssetID{rule5Asset("peer", rule5Peer)}},
	} {
		var value model.AssetAdministrationShellDescriptor
		require.NoError(t, value.UnmarshalJSON([]byte(shellPointDocument)))
		value.Id, value.IdShort, value.CreatedAt = owner.id, owner.label, &created
		value.SpecificAssetIds = owner.assets
		value.SubmodelDescriptors[0].Id, value.SubmodelDescriptors[0].IdShort = wildcardDescriptorChild, owner.label+"Child"
		err := insertShellDescriptorFixture(ctx, fixture.db, value)
		require.NoError(t, err)
	}
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, fixture.db, wildcardDescriptorOther,
		[]types.ISpecificAssetID{rule5Asset("discovery-key", rule5Partner)}))
}

func rule5Asset(name string, values ...string) types.ISpecificAssetID {
	asset := types.NewSpecificAssetID(name, name)
	if len(values) == 0 {
		return asset
	}
	keys := make([]types.IKey, len(values))
	for i, value := range values {
		keys[i] = types.NewKey(types.KeyTypesGlobalReference, value)
	}
	asset.SetExternalSubjectID(types.NewReference(types.ReferenceTypesExternalReference, keys))
	return asset
}

type rule5AssetKeys struct {
	name string
	keys []string
}

type rule5DescriptorDocument struct {
	ID     string `json:"id"`
	Assets []struct {
		Name      string `json:"name"`
		Reference *struct {
			Keys []struct {
				Value string `json:"value"`
			} `json:"keys"`
		} `json:"externalSubjectId"`
	} `json:"specificAssetIds"`
}

func assertRule5MemberKeys(t *testing.T, doc rule5DescriptorDocument, want []rule5AssetKeys) {
	t.Helper()
	require.Len(t, doc.Assets, len(want))
	for i, asset := range doc.Assets {
		require.Equal(t, want[i].name, asset.Name)
		if want[i].keys == nil {
			require.Nil(t, asset.Reference, asset.Name)
			continue
		}
		require.NotNil(t, asset.Reference, asset.Name)
		keys := make([]string, len(asset.Reference.Keys))
		for k, key := range asset.Reference.Keys {
			keys[k] = key.Value
		}
		require.Equal(t, want[i].keys, keys, asset.Name)
	}
}

func rule5DescriptorBody(t *testing.T, raw []byte) rule5DescriptorDocument {
	t.Helper()
	var doc rule5DescriptorDocument
	require.NoError(t, json.Unmarshal(raw, &doc))
	return doc
}

func verifyRule5DescriptorMembers(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	body := pairedDescriptorScalarPayload(t, legacy, guarded, "partner", owner, true)
	assertRule5MemberKeys(t, rule5DescriptorBody(t, body), []rule5AssetKeys{
		{"mixed", []string{rule5Public, rule5Partner}}, {"public", []string{rule5Public}}, {"own", []string{rule5Partner}},
	})
	require.Contains(t, string(body), rule5Referred)
	peer := pairedDescriptorScalarPayload(t, legacy, guarded, "other", owner, true)
	assertRule5MemberKeys(t, rule5DescriptorBody(t, peer), []rule5AssetKeys{
		{"mixed", []string{rule5Public}}, {"peer", []string{rule5Peer}}, {"public", []string{rule5Public}},
	})
	wrong := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOther)
	for _, client := range []environmentReadClient{legacy, guarded} {
		response := client.request(t, "partner", http.MethodGet, wrong, nil, "")
		require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
		require.Empty(t, response.Header.Get("ETag"))
	}
}

func verifyRule5DescriptorClaimBoundaries(t *testing.T, client environmentReadClient) {
	t.Helper()
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	for _, actor := range []string{"missing", "empty", "numeric"} {
		response := client.request(t, actor, http.MethodGet, owner, nil, "")
		require.Equal(t, http.StatusOK, response.Status, string(response.Body))
		require.NotEmpty(t, response.Header.Get("ETag"))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(response.Body, &doc))
		require.Equal(t, wildcardDescriptorOwner, doc["id"])
		require.NotContains(t, doc, "specificAssetIds")
	}
	for _, actor := range []string{"space", "whitespace"} {
		response := client.request(t, actor, http.MethodGet, owner, nil, "")
		require.Equal(t, http.StatusOK, response.Status, string(response.Body))
		assertRule5MemberKeys(t, rule5DescriptorBody(t, response.Body), []rule5AssetKeys{
			{"mixed", []string{rule5Public}}, {"public", []string{rule5Public}},
		})
	}
}

func verifyRule5DescriptorAlternatives(t *testing.T, client environmentReadClient) {
	t.Helper()
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner)
	split := client.request(t, "split", http.MethodGet, owner, nil, "")
	require.Equal(t, http.StatusOK, split.Status, string(split.Body))
	assertRule5MemberKeys(t, rule5DescriptorBody(t, split.Body), []rule5AssetKeys{
		{"mixed", nil}, {"peer", nil}, {"public", nil}, {"own", nil}, {"numeric-key", nil}, {"unlinked", nil},
	})
	restored := client.request(t, "restored", http.MethodGet, owner, nil, "")
	require.Equal(t, http.StatusOK, restored.Status, string(restored.Body))
	assertRule5MemberKeys(t, rule5DescriptorBody(t, restored.Body), []rule5AssetKeys{
		{"mixed", []string{rule5Public, "sibling-key", rule5Partner}}, {"peer", []string{rule5Peer}},
		{"public", []string{rule5Public}}, {"own", []string{rule5Partner}}, {"numeric-key", []string{"42"}}, {"unlinked", nil},
	})
	require.NotEmpty(t, split.Header.Get("ETag"))
	require.NotEmpty(t, restored.Header.Get("ETag"))
	require.NotEqual(t, split.Header.Get("ETag"), restored.Header.Get("ETag"))
}

func verifyRule5DescriptorPageAndChild(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	body := pairedDescriptorScalarPayload(t, legacy, guarded, "partner", "/shell-descriptors?limit=1", false)
	page := assertShellDescriptorPage(t, body, []string{wildcardDescriptorOwner}, "")
	encoded, err := json.Marshal(page[0])
	require.NoError(t, err)
	assertRule5MemberKeys(t, rule5DescriptorBody(t, encoded), []rule5AssetKeys{
		{"mixed", []string{rule5Public, rule5Partner}}, {"public", []string{rule5Public}}, {"own", []string{rule5Partner}},
	})
	owner := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOwner) + "/submodel-descriptors"
	child := owner + "/" + common.EncodeString(wildcardDescriptorChild)
	for _, path := range []string{owner, child} {
		payload := pairedDescriptorScalarPayload(t, legacy, guarded, "partner", path, true)
		require.Contains(t, string(payload), "OwnerAChild")
		require.Contains(t, string(payload), "embedded description")
		require.NotContains(t, string(payload), "sibling-key")
	}
	wrong := "/shell-descriptors/" + common.EncodeString(wildcardDescriptorOther) + "/submodel-descriptors/" + common.EncodeString(wildcardDescriptorChild)
	response := guarded.request(t, "partner", http.MethodGet, wrong, nil, "")
	require.Equal(t, http.StatusNotFound, response.Status, string(response.Body))
	require.Empty(t, response.Header.Get("ETag"))
}
