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

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const catenaDTRFixture = "examples/CatenaXample/"
const catenaDTRAllowedOwner = "urn:fixture:catena:dtr:bound-owner"
const catenaDTRHiddenOwner = "urn:fixture:catena:dtr:unreadable-owner"
const catenaDTRPublicChild = "urn:example:submodel:nameplate"
const catenaDTRRestrictedChild = "urn:example:submodel:serial-part-typization"
const catenaDTRSiblingChild = "urn:fixture:catena:dtr:sibling-only"

func TestCatenaDTRDescendantMasksWithSignedClaims(t *testing.T) {
	t.Parallel()
	legacy, guarded := newFixture(t), newFixture(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		role := "edc_user"
		if actor == "data_provider" || actor == "user" {
			role = actor
		}
		claims := map[string]any{"iss": issuer, "aud": audience, "role": role, "sub": actor, "exp": expiry.Unix()}
		if role == "edc_user" {
			claims["Edc-Bpn"] = actor
		}
		return sign(claims)
	}
	policy := readRegistryOwnerMaskFixture(t, catenaDTRFixture+"security/dtr/access-rules.json")
	_, publisher, protected := semanticDescriptorEnvironment(t, guarded, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), policy, "catena-dtr-descendants")
	require.NoError(t, err)
	protected = append(protected, "GENERAL_ENABLECUSTOMMIDDLEWAREHEADERINJECTION=false")
	normal := append(append([]string{}, protected...), "RLS_PV_ENABLED=false", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH="+privateFile(t, t.TempDir(), "rules.json", policy), "POSTGRES_DSN="+legacy.url.String())
	binary := processBinary(t, "digitaltwinregistryservice")
	first := environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue}
	second := environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue}
	for _, api := range []environmentReadClient{first, second} {
		for _, id := range []string{catenaDTRAllowedOwner, catenaDTRHiddenOwner} {
			resource := catenaDTRDocument(t, id)
			created := api.request(t, "data_provider", http.MethodPost, "/shell-descriptors", resource, "")
			require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
		}
	}
	verifyCatenaDTRDescendantRead(t, first, second)
	verifyCatenaDTRHiddenOwner(t, first, second)
}

func catenaDTRReference(keys ...string) map[string]any {
	values := make([]map[string]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, map[string]string{"type": "GlobalReference", "value": key})
	}
	return map[string]any{"type": "ExternalReference", "keys": values}
}

func catenaDTRDocument(t *testing.T, id string) []byte {
	t.Helper()
	var input map[string]any
	raw := readRegistryOwnerMaskFixture(t, catenaDTRFixture+"data/shell-descriptor.json")
	require.NoError(t, json.Unmarshal(raw, &input))
	input["id"], input["createdAt"] = id, shellDescriptorPutCreatedAt
	children := input["submodelDescriptors"].([]any)
	public, private := children[0].(map[string]any), children[1].(map[string]any)
	public["supplementalSemanticIds"] = []any{catenaDTRReference("PUBLIC_READABLE", "BPN_COMPANY_003"), catenaDTRReference("BPN_COMPANY_002")}
	private["supplementalSemanticIds"] = []any{catenaDTRReference("BPN_COMPANY_001", "BPN_COMPANY_002"), catenaDTRReference("BPN_COMPANY_003")}
	input["submodelDescriptors"] = append(children, map[string]any{"id": catenaDTRSiblingChild, "endpoints": private["endpoints"],
		"supplementalSemanticIds": []any{catenaDTRReference("BPN_COMPANY_003")}})
	if id == catenaDTRHiddenOwner {
		delete(input, "globalAssetId")
		for _, item := range input["specificAssetIds"].([]any) {
			item.(map[string]any)["externalSubjectId"] = catenaDTRReference("BPN_COMPANY_003")
		}
	}
	body, err := json.Marshal(input)
	require.NoError(t, err)
	return body
}

func verifyCatenaDTRDescendantRead(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	owner := ownedMatchRoute(catenaDTRAllowedOwner)
	list := owner + "/submodel-descriptors"
	public := list + "/" + common.EncodeString(catenaDTRPublicChild)
	private := list + "/" + common.EncodeString(catenaDTRRestrictedChild)
	sibling := list + "/" + common.EncodeString(catenaDTRSiblingChild)
	for _, tc := range []struct {
		actor  string
		path   string
		status int
	}{
		{"BPN_COMPANY_001", owner, http.StatusOK}, {"BPN_COMPANY_001", list, http.StatusOK},
		{"BPN_COMPANY_001", private, http.StatusOK}, {"BPN_COMPANY_001", sibling, http.StatusNotFound},
		{"user", public, http.StatusOK}, {"user", private, http.StatusNotFound},
		{"BPN_COMPANY_002", public, http.StatusOK}, {"BPN_COMPANY_003", sibling, http.StatusOK},
		{"data_provider", owner, http.StatusOK},
	} {
		first := legacy.request(t, tc.actor, http.MethodGet, tc.path, nil, "")
		second := guarded.request(t, tc.actor, http.MethodGet, tc.path, nil, "")
		require.Equal(t, tc.status, first.Status, string(first.Body))
		require.Equal(t, first.Status, second.Status, string(second.Body))
		if tc.status == http.StatusOK {
			require.Equal(t, ownedMatchCanonicalDates(t, first.Body), ownedMatchCanonicalDates(t, second.Body))
		}
	}
}

func verifyCatenaDTRHiddenOwner(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	owner := ownedMatchRoute(catenaDTRHiddenOwner)
	list := owner + "/submodel-descriptors"
	first := legacy.request(t, "BPN_COMPANY_001", http.MethodGet, list, nil, "")
	require.Equal(t, http.StatusOK, first.Status, string(first.Body))
	require.JSONEq(t, `{"result":[],"paging_metadata":{}}`, string(first.Body))
	for _, path := range []string{owner, list, list + "/" + common.EncodeString(catenaDTRPublicChild)} {
		result := guarded.request(t, "BPN_COMPANY_001", http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusNotFound, result.Status, string(result.Body))
		require.Empty(t, result.Header.Get("ETag"))
	}
}
