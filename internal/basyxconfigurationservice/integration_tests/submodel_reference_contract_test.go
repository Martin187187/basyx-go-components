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
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func rootReferenceRequest(ctx context.Context, handler http.Handler, actor, id, validator string) *httptest.ResponseRecorder {
	return submodelRepresentationRequest(ctx, handler, actor, id, "/$reference", validator)
}

func submodelRepresentationRequest(ctx context.Context, handler http.Handler, actor, id, suffix, validator string) *httptest.ResponseRecorder {
	return resourceRepresentationRequest(ctx, handler, actor, "/submodels/"+common.EncodeString(id)+suffix, validator)
}

func resourceRepresentationRequest(ctx context.Context, handler http.Handler, actor, path, validator string) *httptest.ResponseRecorder {
	ctx = context.WithValue(ctx, auth.ClaimsKey, auth.Claims{"sub": actor, "iss": "root-ref-test"})
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if validator != "" {
		req.Header.Set("If-None-Match", validator)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestProtectedSubmodelReferenceMatchesNormalRoute(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, pub, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	conditional := elementReadTestRule("conditional", "/submodels/*")
	conditional["FORMULA"] = map[string]any{"$and": []any{conditional["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": "$sm#idShort"}, {"$strVal": "Visible"}}}}}
	rules := []map[string]any{elementReadTestRule("reader", "/submodels/*"), elementReadTestRule("one", "/submodels/"+common.EncodeString("model:A")+"/$reference"),
		elementReadTestRule("mask", "/submodels/*", "$sme#value"), conditional}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = pub.ImportPolicyAndActivate(t.Context(), raw, "root-reference")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		actor, id string
		status    int
	}{
		{"reader", "model:A", 200}, {"one", "model:A", 200}, {"one", "model:B", 403},
		{"conditional", "model:A", 200}, {"conditional", "model:B", 404}, {"conditional", "model:unknown", 404},
		{"mask", "model:A", 200}, {"reader", "model:unknown", 404}, {"stranger", "model:A", 403},
	} {
		t.Run(tc.actor+"/"+tc.id, func(t *testing.T) {
			want := rootReferenceRequest(ctx, legacy, tc.actor, tc.id, "")
			got := rootReferenceRequest(ctx, guarded, tc.actor, tc.id, "")
			require.Equal(t, tc.status, want.Code, want.Body.String())
			require.Equal(t, want.Code, got.Code, got.Body.String())
			requireHTTPBodyParity(t, want, got)
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
			if tc.status == http.StatusOK {
				require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"model:A"}]}`, got.Body.String())
				tag := want.Header().Get("ETag")
				require.NotEmpty(t, tag)
				conditional := rootReferenceRequest(ctx, guarded, tc.actor, tc.id, tag)
				require.Equal(t, http.StatusNotModified, conditional.Code)
				require.Empty(t, conditional.Body.String())
			}
		})
	}
	verifyRootReferenceRelationship(ctx, t, f, guarded)
	verifyRootReferenceBinding(ctx, t, f)
	conditional["FORMULA"] = map[string]any{"$and": []any{conditional["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": "$sme#value"}, {"$strVal": "unqualified"}}}}}
	raw, err = json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = pub.ImportPolicyAndActivate(t.Context(), raw, "root-reference-fields")
	require.NoError(t, err)
	for _, id := range []string{"model:A", "model:unknown"} {
		got := rootReferenceRequest(ctx, guarded, "conditional", id, "")
		require.Equal(t, http.StatusServiceUnavailable, got.Code, got.Body.String())
	}
	require.Equal(t, http.StatusOK, rootReferenceRequest(ctx, guarded, "reader", "model:A", "").Code)
}

func verifyRootReferenceBinding(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	control := f.service(t, f.protected, "alpha")
	for _, route := range []struct{ method, path, id string }{
		{http.MethodGet, "/submodels/" + common.EncodeString("model:B") + "/$reference", "model:A"},
		{http.MethodGet, "/submodels/" + common.EncodeString("model:A") + "/$value", "model:A"},
		{http.MethodPost, "/submodels/" + common.EncodeString("model:A") + "/$reference", "model:A"},
	} {
		tx, err := control.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": route.method, "path": route.path, "identifier": route.id, "elementPath": "", "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}})
		var count int
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_reference")).Select(goqu.COUNT("*")), &count)
		require.Zero(t, count)
		require.NoError(t, tx.Rollback())
	}
}

func verifyRootReferenceRelationship(ctx context.Context, t *testing.T, f *scopeFixture, guarded http.Handler) {
	t.Helper()
	actor, issuer := verifiedReadActor(t, guarded, "grantee")
	g := rebac.Grant{ObjectType: "submodel", Relation: "viewer", SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "grantee"), SubjectIssuer: issuer, SubjectName: "grantee", CreatedBy: "root-reference"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq("model:A")), &g.ObjectUUID))
	g.ObjectKey = "submodel:" + g.ObjectUUID
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	alpha := f.service(t, f.alpha, "alpha")
	elementOnly := g
	elementOnly.ObjectType, elementOnly.ElementPath = rebac.TypeElement, "Reading"
	elementOnly.ObjectKey = rebac.ElementKey(g.ObjectUUID, elementOnly.ElementPath)
	require.True(t, insertGrant(t, alpha, elementOnly))
	require.Equal(t, http.StatusForbidden, rootReferenceRequest(ctx, actor, "grantee", "model:A", "").Code)
	require.True(t, insertGrant(t, alpha, g))
	got := rootReferenceRequest(ctx, actor, "grantee", "model:A", "")
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	require.Equal(t, http.StatusForbidden, rootReferenceRequest(ctx, actor, "grantee", "model:B", "").Code)
	tx, err := alpha.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, g))
	require.NoError(t, tx.Commit())
	require.Equal(t, http.StatusForbidden, rootReferenceRequest(ctx, actor, "grantee", "model:A", got.Header().Get("ETag")).Code)
}

func TestSubmodelReferenceUsesRootAndElementSemanticKeys(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"collection_data", "root_semantic_keys"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	cfg, pub, legacy, guarded := guardedReadFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		name, field, key string
		status           int
	}{
		{"root", "$sm#semanticId.keys[].value", "urn:test:root-semantic", http.StatusOK},
		{"element", "$sme#semanticId.keys[].value", "urn:scope:test:collection", http.StatusOK},
		{"child cannot supply root", "$sm#semanticId.keys[].value", "urn:scope:test:collection", http.StatusNotFound},
		{"root cannot supply child", "$sme#semanticId.keys[].value", "urn:test:root-semantic", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := elementReadTestRule("semantic", "/submodels/*")
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], map[string]any{"$eq": []map[string]string{{"$strVal": tc.key}, {"$field": tc.field}}}}}
			raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
			require.NoError(t, err)
			_, err = pub.ImportPolicyAndActivate(t.Context(), raw, "root-reference-semantics")
			require.NoError(t, err)
			want := rootReferenceRequest(ctx, legacy, "semantic", collectionIdentifier, "")
			got := rootReferenceRequest(ctx, guarded, "semantic", collectionIdentifier, "")
			require.Equal(t, tc.status, want.Code, want.Body.String())
			require.Equal(t, want.Code, got.Code, got.Body.String())
			requireHTTPBodyParity(t, want, got)
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		})
	}
}

func TestSubmodelReadIdentifierSpellings(t *testing.T) {
	f := newFixture(t)
	seedRootMetadata(t, f, metadataID)
	cfg, pub, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	raw := "/submodels/" + common.EncodeString(metadataID)
	padded := "/submodels/" + base64.URLEncoding.EncodeToString([]byte(metadataID))
	require.NotEqual(t, raw, padded)
	rules := []map[string]any{elementReadTestRule("read", "/submodels/*"),
		elementReadTestRule("padded-metadata", padded+"/$metadata", "$sm#idShort")}
	for subject, id := range map[string]string{"named": metadataID, "all-models": "*"} {
		rule := elementReadTestRule(subject, "/submodels/*")
		rule["OBJECTS"] = []map[string]string{{"IDENTIFIABLE": `$sm("` + id + `")`}}
		rules = append(rules, rule)
	}
	const child = "/submodel-elements/ConfidentialChild"
	for _, suffix := range []string{"/$reference", child} {
		rules = append(rules, elementReadTestRule("raw", raw+suffix), elementReadTestRule("padded", padded+suffix))
	}
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = pub.ImportPolicyAndActivate(t.Context(), policy, "submodel-wire-spellings")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, suffix := range []string{"/$metadata", "/$reference", child, child + "/$metadata", child + "/$reference", child + "/$value", child + "/$path"} {
		expected := resourceRepresentationRequest(ctx, legacy, "read", raw+suffix, "")
		require.Equal(t, http.StatusOK, expected.Code, expected.Body.String())
		for _, root := range []string{raw, padded} {
			for _, api := range []http.Handler{legacy, guarded} {
				result := resourceRepresentationRequest(ctx, api, "read", root+suffix, "")
				require.Equal(t, expected.Code, result.Code, result.Body.String())
				requireHTTPBodyParity(t, expected, result)
				tag := result.Header().Get("ETag")
				require.NotEmpty(t, tag)
				require.Equal(t, expected.Header().Get("ETag"), tag)
				require.Equal(t, http.StatusNotModified, resourceRepresentationRequest(ctx, api, "read", root+suffix, tag).Code)
			}
		}
	}
	for _, api := range []http.Handler{legacy, guarded} {
		result := resourceRepresentationRequest(ctx, api, "padded-metadata", padded+"/$metadata", "")
		require.Equal(t, http.StatusOK, result.Code, result.Body.String())
		var metadata map[string]any
		require.NoError(t, json.Unmarshal(result.Body.Bytes(), &metadata))
		require.NotContains(t, metadata, "idShort")
		require.Equal(t, http.StatusForbidden, resourceRepresentationRequest(ctx, api, "padded-metadata", raw+"/$metadata", "").Code)
	}
	for _, suffix := range []string{"/$reference", child} {
		for _, api := range []http.Handler{legacy, guarded} {
			require.Equal(t, http.StatusOK, resourceRepresentationRequest(ctx, api, "all-models", padded+suffix, "").Code)
			require.Equal(t, http.StatusOK, resourceRepresentationRequest(ctx, api, "named", raw+suffix, "").Code)
			require.Equal(t, http.StatusForbidden, resourceRepresentationRequest(ctx, api, "named", padded+suffix, "").Code)
			require.Equal(t, http.StatusOK, resourceRepresentationRequest(ctx, api, "raw", raw+suffix, "").Code)
			require.Equal(t, http.StatusForbidden, resourceRepresentationRequest(ctx, api, "raw", padded+suffix, "").Code)
			require.Equal(t, http.StatusOK, resourceRepresentationRequest(ctx, api, "padded", padded+suffix, "").Code)
			require.Equal(t, http.StatusForbidden, resourceRepresentationRequest(ctx, api, "padded", raw+suffix, "").Code)
		}
	}
}
