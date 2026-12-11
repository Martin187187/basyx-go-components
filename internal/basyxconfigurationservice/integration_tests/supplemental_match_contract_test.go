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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/stretchr/testify/require"
)

func TestCatenaSupplementalMatchMetadata(t *testing.T) {
	f := newFixture(t)
	const id = "urn:test:metadata:scope-bpn"
	raw := metadataFixture(t, id)
	reference := func(values ...string) map[string]any {
		var keys []any
		for _, value := range values {
			keys = append(keys, map[string]any{"type": "GlobalReference", "value": value})
		}
		return map[string]any{"type": "ExternalReference", "keys": keys}
	}
	visibleModel := map[string]any{"type": "ModelReference", "keys": []any{map[string]any{"type": "Submodel", "value": "BPN1"}}}
	fullModel := map[string]any{"type": "ModelReference", "keys": []any{
		map[string]any{"type": "Submodel", "value": "BPN1"}, map[string]any{"type": "Property", "value": "PRIVATE"},
	}}
	raw["supplementalSemanticIds"] = []any{fullModel, reference("PRIVATE"), reference("PUBLIC_READABLE"), reference("BPN2")}
	model, err := jsonization.SubmodelFromJsonable(raw)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
	const private = id + ":private"
	privateModel := metadataFixture(t, private)
	privateModel["supplementalSemanticIds"] = []any{reference("BPN3")}
	model, err = jsonization.SubmodelFromJsonable(privateModel)
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
	cfg, pub, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	policy, err := os.ReadFile("../../../examples/CatenaXample/security/smrepo/access-rules.json")
	require.NoError(t, err)
	_, err = pub.ImportPolicyAndActivate(t.Context(), policy, "catena-file")
	require.NoError(t, err)
	read := func(api http.Handler, resource, role, bpn string) *httptest.ResponseRecorder {
		claims := auth.Claims{"sub": "actor", "role": role, "iss": "metadata-issuer"}
		if bpn != "" {
			claims["Edc-Bpn"] = bpn
		}
		ctx := context.WithValue(common.ContextWithConfig(t.Context(), cfg), auth.ClaimsKey, claims)
		res := httptest.NewRecorder()
		path := "/submodels/" + common.EncodeString(resource) + "/$metadata"
		api.ServeHTTP(res, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		return res
	}
	for _, tc := range []struct {
		role, bpn string
		want      []any
	}{
		{"data_provider", "", raw["supplementalSemanticIds"].([]any)},
		{"user", "BPN1", []any{visibleModel, reference("PUBLIC_READABLE")}},
		{"edc_user", "BPN2", []any{reference("PUBLIC_READABLE"), reference("BPN2")}},
		{"user", "", []any{reference("PUBLIC_READABLE")}},
	} {
		lhs, rhs := read(legacy, id, tc.role, tc.bpn), read(guarded, id, tc.role, tc.bpn)
		require.Equal(t, http.StatusOK, lhs.Code, lhs.Body.String())
		require.Equal(t, lhs.Code, rhs.Code, rhs.Body.String())
		requireHTTPBodyParity(t, lhs, rhs)
		require.Equal(t, lhs.Header().Get("ETag"), rhs.Header().Get("ETag"))
		var got map[string]any
		require.NoError(t, json.Unmarshal(rhs.Body.Bytes(), &got))
		require.Equal(t, tc.want, got["supplementalSemanticIds"])
		require.NotContains(t, got, "submodelElements")
	}
	want := read(legacy, private, "user", "BPN1")
	require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, want.Code)
	require.Equal(t, want.Code, read(guarded, private, "user", "BPN1").Code)
	require.Equal(t, http.StatusOK, read(guarded, private, "user", "BPN3").Code)
}
