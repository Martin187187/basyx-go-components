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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	smcontroller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const collectionIdentifier = "urn:test:protected:collection"

func collectionPolicy(t *testing.T, subjects map[string]string) []byte {
	t.Helper()
	rules := make([]map[string]any, 0, len(subjects))
	for subject, mask := range subjects {
		rules = append(rules, elementReadTestRule(subject, "/submodels/*", mask))
	}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return raw
}

func elementReadTestRule(subject, route string, masks ...string) map[string]any {
	rule := map[string]any{"ACL": map[string]any{"ATTRIBUTES": []any{map[string]string{"CLAIM": "sub"}}, "RIGHTS": []string{"READ"}, "ACCESS": "ALLOW"},
		"OBJECTS": []any{map[string]string{"ROUTE": route}},
		"FORMULA": map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "sub"}}, map[string]string{"$strVal": subject}}}}
	var filters []map[string]any
	for _, mask := range masks {
		if mask != "" {
			filters = append(filters, map[string]any{"FRAGMENT": mask, "CONDITION": map[string]bool{"$boolean": false}})
		}
	}
	if len(filters) == 1 {
		rule["FILTER"] = filters[0]
	} else if len(filters) > 1 {
		rule["FILTERLIST"] = filters
	}
	return rule
}

func guardedTestRouter(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, reader *dbpolicy.Reader, pointGrants bool) http.Handler {
	t.Helper()
	writer := f.db
	if reader != nil {
		writer = f.service(t, f.alpha, "alpha")
	}
	backend, err := smpersistence.NewSubmodelDatabaseFromPools(writer, writer, nil, "off")
	require.NoError(t, err)
	backend.SetProtectedReader(reader)
	backend.SetStrictControl(reader != nil)
	router := chi.NewRouter()
	settings := auth.ABACSettings{Enabled: true, ModelProvider: publisher}
	if pointGrants {
		runtime := rebac.Runtime{Coordinator: rebac.NewCoordinator(writer, common.ReBACConfig{Enabled: true, SubjectClaim: "sub"}, nil)}
		runtime.SetPointReadAdmission(backend.PointReadAdmission(), reader != nil)
		if reader != nil {
			runtime.RegisterIdentifierPage("/query/submodels")
		}
		runtime.Coordinator.MarkReady()
		settings.ReBAC = runtime.Coordinator
	}
	router.Use(auth.ABACMiddleware(settings))
	service := smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend)
	guard := common.NewConditionalGuard(nil)
	for _, route := range smcontroller.NewSubmodelRepositoryAPIAPIController(service, "", "off").Routes() {
		router.Method(route.Method, route.Pattern, guard.Wrap(route.Pattern, backend.ProtectedRoute(route.Method, route.Pattern, route.HandlerFunc)))
	}
	return router
}

func collectionResponse(ctx context.Context, t *testing.T, router http.Handler, subject, path string, headers ...http.Header) *httptest.ResponseRecorder {
	t.Helper()
	return elementResponse(ctx, t, router, subject, collectionIdentifier, path, headers...)
}

func elementResponse(ctx context.Context, t *testing.T, router http.Handler, subject, identifier, path string, headers ...http.Header) *httptest.ResponseRecorder {
	t.Helper()
	ctx = context.WithValue(ctx, auth.ClaimsKey, auth.Claims{"sub": subject, "iss": "collection-test"})
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/submodels/"+common.EncodeString(identifier)+"/submodel-elements/"+path, nil)
	for _, values := range headers {
		for name := range values {
			request.Header.Set(name, values.Get(name))
		}
	}
	result := httptest.NewRecorder()
	router.ServeHTTP(result, request)
	return result
}

func requireHTTPBodyParity(t *testing.T, want, got *httptest.ResponseRecorder) {
	t.Helper()
	switch {
	case want.Code >= http.StatusBadRequest:
		require.Equal(t, errorWithoutTimestamps(t, want), errorWithoutTimestamps(t, got))
	case want.Code == http.StatusNotModified:
		require.Empty(t, want.Body.Bytes())
		require.Empty(t, got.Body.Bytes())
	default:
		require.JSONEq(t, want.Body.String(), got.Body.String())
	}
}

func errorWithoutTimestamps(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	messages, ok := body["messages"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, messages)
	for _, raw := range messages {
		message, ok := raw.(map[string]any)
		require.True(t, ok)
		stamp, ok := message["timestamp"].(string)
		require.True(t, ok)
		_, err := time.Parse(time.RFC3339Nano, stamp)
		require.NoError(t, err)
		delete(message, "timestamp")
	}
	return body
}

func guardedReadFixture(t *testing.T, f *scopeFixture) (*common.Config, *abacpolicy.Repository, http.Handler, http.Handler) {
	t.Helper()
	return guardedReadFixtureAt(t, f, nil, false)
}

func guardedReadFixtureAt(t *testing.T, f *scopeFixture, standby *url.URL, pointGrants bool) (*common.Config, *abacpolicy.Repository, http.Handler, http.Handler) {
	t.Helper()
	key := f.installSigningKey(t, f.protected)
	f.testReadKey = key
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	cfg := &common.Config{PolicyEnforcementEnabled: true, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"}, ReBAC: common.ReBACConfig{Enabled: true, SubjectClaim: "sub"}}
	dsn := f.url
	if standby != nil {
		waitForFixtureReplay(t, f.db, standby)
		dsn.Host = standby.Host
	}
	dsn.User = url.UserPassword(f.protected, "scope-integration")
	t.Setenv("RLS_PV_PROTECTED_READER_DSN", dsn.String())
	keyFile := filepath.Join(t.TempDir(), "reader.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(key)), 0600))
	t.Setenv("RLS_PV_BINDING_KEY_FILE", keyFile)
	reader, err := dbpolicy.OpenReader(t.Context(), cfg, "submodelrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	routes := chi.NewRouter()
	for _, route := range smcontroller.NewSubmodelRepositoryAPIAPIController(nil, "", "off").Routes() {
		if route.Method == http.MethodGet || route.Pattern == "/query/submodels" {
			routes.Method(route.Method, route.Pattern, route.HandlerFunc)
		}
	}
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", routes, "")
	require.NoError(t, err)
	return cfg, publisher, guardedTestRouter(t, f, publisher, nil, false), guardedTestRouter(t, f, publisher, reader, pointGrants)
}

func verifiedReadActor(t *testing.T, router http.Handler, subject string) (http.Handler, string) {
	t.Helper()
	issuer, issue := recorderTestIdentity(t)
	const audience = "read-fixture"
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: audience}})
	require.NoError(t, err)
	cfg := &common.Config{OIDC: common.OIDCConfig{TrustlistPath: privateFile(t, t.TempDir(), "read-trust.json", trust)}}
	verifier, _, err := auth.NewAudienceBoundOIDC(t.Context(), cfg)
	require.NoError(t, err)
	token := issue(subject, audience, time.Now().Add(time.Hour))
	handler := verifier.Middleware(router)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		handler.ServeHTTP(w, r)
	}), issuer
}

func TestProtectedCollectionMatchesNormalHTTP(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, reference, protected := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"all": "", "scope": "$sme.C.Group#value", "mask": "$sme.C.Group.B#value", "sem": "$sme.C.Group#semanticId", "names": "$sme#idShort"}), "test")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, subject := range []string{"all", "scope", "mask", "sem", "names", "denied"} {
		for _, path := range []string{"C", "C?level=core", "C.Group", "C.Missing"} {
			want := collectionResponse(ctx, t, reference, subject, path)
			got := collectionResponse(ctx, t, protected, subject, path)
			require.Equal(t, want.Code, got.Code, "%s %s: %s, want %s", subject, path, got.Body.String(), want.Body.String())
			requireHTTPBodyParity(t, want, got)
			if path == "C" && subject == "all" {
				require.Equal(t, http.StatusOK, got.Code)
				require.Contains(t, got.Body.String(), "data-C.Group.B")
			}
			if path == "C" && subject == "scope" {
				require.NotContains(t, got.Body.String(), "data-C.Group.A")
			}
		}
	}
	verifyCollectionGrant(ctx, t, f, protected)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "unsupported_collection_child"))
	all := collectionResponse(ctx, t, protected, "all", "C")
	require.Equal(t, http.StatusOK, all.Code, all.Body.String())
	require.Contains(t, all.Body.String(), `"modelType":"MultiLanguageProperty"`)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "unsupported_collection_operation"))
	all = collectionResponse(ctx, t, protected, "all", "C")
	require.NotEqual(t, http.StatusOK, all.Code)
	require.Contains(t, all.Body.String(), "SMREPO-PROTECTEDREAD-UNSUPPORTED")
	require.Equal(t, http.StatusOK, collectionResponse(ctx, t, protected, "scope", "C").Code)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"all": "$sme.C.Group"}), "unsupported")
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")
}

func verifyCollectionGrant(ctx context.Context, t *testing.T, f *scopeFixture, protected http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, protected, "mask")
	var id string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier)), &id))
	g := rebac.Grant{ObjectKey: rebac.ElementKey(id, "C.Group.B"), ObjectType: rebac.TypeElement, ObjectUUID: id, ElementPath: "C.Group.B",
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "mask"), SubjectIssuer: issuer, SubjectName: "mask", CreatedBy: "collection-test"}
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	resp := collectionResponse(ctx, t, signed, "mask", "C")
	require.Equal(t, http.StatusOK, resp.Code)
	require.NotContains(t, resp.Body.String(), "data-C.Group.B")
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), g))
	resp = collectionResponse(ctx, t, signed, "mask", "C")
	require.Equal(t, http.StatusOK, resp.Code)
	require.Contains(t, resp.Body.String(), "data-C.Group.B")
	claimsOnly := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), auth.ClaimsKey, auth.Claims{"iss": issuer, "sub": "mask"})
		protected.ServeHTTP(w, r.WithContext(ctx))
	})
	resp = collectionResponse(ctx, t, claimsOnly, "mask", "C")
	require.Equal(t, http.StatusOK, resp.Code)
	require.NotContains(t, resp.Body.String(), "data-C.Group.B")
}

func TestCollectionMaskIntersectionAcrossMatchingRules(t *testing.T) {
	f := newFixture(t)
	probe := func(rules [][]string, want []string) {
		t.Helper()
		input := make([][]map[string]any, 0, len(rules))
		for _, rule := range rules {
			filters := make([]map[string]any, 0, len(rule))
			for _, path := range rule {
				filters = append(filters, map[string]any{"FRAGMENT": path, "CONDITION": map[string]bool{"$boolean": false}})
			}
			input = append(input, filters)
		}
		raw, err := json.Marshal(input)
		require.NoError(t, err)
		q := dialect.Select(goqu.Func("basyx_enforcement.collection_masks", goqu.L("ARRAY(SELECT jsonb_array_elements(?::jsonb))", string(raw))))
		var output []byte
		require.NoError(t, readRow(t, f.db, q, &output))
		if rules == nil {
			require.Nil(t, output)
			return
		}
		var result map[string]bool
		require.NoError(t, json.Unmarshal(output, &result))
		keys := make([]string, 0, len(result))
		for key, masked := range result {
			require.True(t, masked)
			keys = append(keys, key)
		}
		require.ElementsMatch(t, want, keys)
	}
	probe(nil, nil)
	probe([][]string{{}}, nil)
	probe([][]string{{"$sme#value", "$sme.Group.A#idShort"}, {}}, nil)
	probe([][]string{{"$sme#value", "$sme.A#idShort"}, {"$sme.B#value", "$sme.A#value"}}, []string{"$sme.A#value", "$sme.B#value"})
	probe([][]string{{"$sme.A#value", "$sme.A#value", "$sme.B#value"}, {"$sme.A#value", "$sme.C#value"}, {"$sme#value"}}, []string{"$sme.A#value"})
	probe([][]string{{"$sme#value", "$sme.A#value", "$sme.A#semanticId"}, {"$sme#value", "$sme#semanticId"}}, []string{"$sme#value", "$sme.A#semanticId"})
}
