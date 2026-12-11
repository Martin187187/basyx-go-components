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
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const archivedReBACPublicModel = "urn:fixture:rebac-stock:public"

func TestOrdinarySubmodelArchivedReBACReadPolicy(t *testing.T) {
	policy, err := os.ReadFile("../../common/security/rebac/integration_tests/security_env/access-rules.json")
	require.NoError(t, err)
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		storeWholeNamedSubmodel(t, f, archivedReBACPublicModel, "public", []any{
			archivedReBACProperty("open", "visible-root"),
			archivedReBACProperty("secret", "hidden-root"),
			map[string]any{"modelType": "SubmodelElementCollection", "idShort": "group", "value": []any{
				archivedReBACProperty("open", "visible-child"), archivedReBACProperty("secret", "hidden-child"),
			}},
		})
		storeWholeNamedSubmodel(t, f, "urn:fixture:rebac-stock:private", "private", []any{archivedReBACProperty("open", "private-root")})
	}
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "exp": expiry.Unix(), "role": "editor"})
	}
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, policy)
	for _, mount := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(mount, func(t *testing.T) {
			binary := processBinary(t, mount)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifyArchivedReBACModel(t, pair)
			verifyArchivedReBACPages(t, pair)
		})
	}
}

func archivedReBACProperty(label, value string) map[string]any {
	return map[string]any{"modelType": "Property", "idShort": label, "valueType": "xs:string", "value": value}
}

func verifyArchivedReBACModel(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	target := "/submodels/" + common.EncodeString(archivedReBACPublicModel)
	left, result := pair.get(t, "editor", target)
	require.NotEmpty(t, left.Header.Get("ETag"))
	require.Equal(t, left.Header.Get("ETag"), result.Header.Get("ETag"))
	assertArchivedReBACProjection(t, string(result.Body))
	_, elements := pair.get(t, "editor", target+"/submodel-elements?limit=4")
	assertArchivedReBACProjection(t, string(elements.Body))
	for _, path := range []string{target + "/submodel-elements/secret", target + "/submodel-elements/group.secret"} {
		for _, client := range []environmentReadClient{pair.legacy, pair.guarded} {
			denied := client.request(t, "editor", http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
		}
	}
}

func verifyArchivedReBACPages(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	_, list := pair.get(t, "editor", "/submodels?limit=4")
	assertArchivedReBACProjection(t, string(list.Body))
	require.NotContains(t, string(list.Body), "private-root")
	raw, err := json.Marshal(map[string]any{"$condition": queryFieldEquals("$sm#id", archivedReBACPublicModel)})
	require.NoError(t, err)
	left := pair.legacy.request(t, "editor", http.MethodPost, "/query/submodels", raw, "")
	right := pair.guarded.request(t, "editor", http.MethodPost, "/query/submodels", raw, "")
	require.Equal(t, http.StatusOK, left.Status, string(left.Body))
	require.Equal(t, left.Status, right.Status, string(right.Body))
	require.JSONEq(t, string(left.Body), string(right.Body))
	assertArchivedReBACProjection(t, string(right.Body))
}

func assertArchivedReBACProjection(t *testing.T, body string) {
	t.Helper()
	require.Contains(t, body, "visible-root")
	require.Contains(t, body, "visible-child")
	require.NotContains(t, body, "hidden-root")
	require.NotContains(t, body, "hidden-child")
}
