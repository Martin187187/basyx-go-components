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
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	aasapi "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/api"
	aasdb "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	controller "github.com/eclipse-basyx/basyx-go-components/pkg/aasrepositoryapi/go"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const shellReferenceID = "urn:test:shell:reference:1"

func storeShellReferenceFixture(t *testing.T, f *scopeFixture, id, name string) {
	t.Helper()
	asset := types.NewAssetInformation(types.AssetKindInstance)
	assetID := "urn:asset:" + name
	asset.SetGlobalAssetID(&assetID)
	assetType := "Component"
	asset.SetAssetType(&assetType)
	thumbnail := types.NewResource("https://assets.example.test/part.png")
	mime := "image/png"
	thumbnail.SetContentType(&mime)
	asset.SetDefaultThumbnail(thumbnail)
	asset.SetSpecificAssetIDs([]types.ISpecificAssetID{types.NewSpecificAssetID("serial", "public-A"), types.NewSpecificAssetID("batch", "public-B")})

	model := types.NewAssetAdministrationShell(id, asset)
	model.SetIDShort(&name)
	var refs []types.IReference
	for _, key := range []string{"urn:fixture:first", "urn:visible:A", "urn:visible:B", "urn:fixture:last"} {
		refs = append(refs, types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, key)}))
	}
	model.SetSubmodels(refs)
	persistShellFixture(t, f, model)
}

func persistShellFixture(t *testing.T, f *scopeFixture, model types.IAssetAdministrationShell) {
	t.Helper()
	db, err := aasdb.NewAssetAdministrationShellDatabaseFromDB(f.db, "off")
	require.NoError(t, err)
	require.NoError(t, db.CreateAssetAdministrationShell(common.ContextWithConfig(t.Context(), &common.Config{}), model))
}

func shellReferenceRules() []map[string]any {
	path := "/shells/" + common.EncodeString(shellReferenceID) + "/$reference"
	rules := []map[string]any{elementReadTestRule("reader", "/shells/*"), elementReadTestRule("exact", path),
		elementReadTestRule("masked", path, "$aas#idShort", "$aas#assetInformation.globalAssetId", "$aas#submodels[]")}
	object := elementReadTestRule("object", path)
	object["OBJECTS"] = []map[string]string{{"IDENTIFIABLE": `$aas("` + shellReferenceID + `")`}}
	padded := "/shells/" + base64.URLEncoding.EncodeToString([]byte(shellReferenceID)) + "/$reference"
	rules = append(rules, object, elementReadTestRule("padded", padded, "$aas#idShort"))
	for _, tc := range []struct{ actor, field, want string }{
		{"named", "$aas#idShort", "Primary"}, {"asset", "$aas#assetInformation.globalAssetId", "urn:asset:Primary"}, {"wrong", "$aas#idShort", "Other"},
	} {
		rule := elementReadTestRule(tc.actor, path)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": tc.field}, {"$strVal": tc.want}}}}}
		rules = append(rules, rule)
	}
	rules = append(rules, shellAssetRules()...)
	rules = append(rules, decoratedAssetRules()...)
	rules = append(rules, shellPageRules()...)
	rules = append(rules, shellIdentifierRules()...)
	return append(rules, shellListRules()...)
}

func shellRuleRepository(t *testing.T, db *sql.DB) *abacpolicy.Repository {
	t.Helper()
	routes := chi.NewRouter()
	routes.Get("/shells/$reference", func(http.ResponseWriter, *http.Request) {})
	routes.Post(shellQueryRoute, func(http.ResponseWriter, *http.Request) {})
	for _, suffix := range []string{"", "/$reference", "/asset-information", "/submodel-refs"} {
		routes.Get("/shells/{aasIdentifier}"+suffix, func(http.ResponseWriter, *http.Request) {})
	}
	doc, err := abacpolicy.NewRepository(db, "alpha", routes, "")
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": shellReferenceRules()}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(t.Context(), raw, "shell-reference")
	require.NoError(t, err)
	return doc
}

func shellReferenceRouter(t *testing.T, db *sql.DB, doc *abacpolicy.Repository, reader *dbpolicy.Reader, relationships bool) http.Handler {
	t.Helper()
	backend, err := aasdb.NewAssetAdministrationShellDatabaseFromDB(db, "off")
	require.NoError(t, err)
	cfg := auth.ABACSettings{Enabled: true, ModelProvider: doc}
	if relationships {
		runtime := rebac.Runtime{Coordinator: rebac.NewCoordinator(db, common.ReBACConfig{Enabled: true, SubjectClaim: "sub"}, nil)}
		runtime.Coordinator.MarkReady()
		if reader != nil {
			runtime.SetPointReadAdmission(func(ctx context.Context, id, element string) (bool, error) {
				return reader.HasPointReadGrant(ctx, db, id, element)
			}, true)
			runtime.RegisterIdentifierPage(shellQueryRoute)
			runtime.RegisterIdentifierPage("/shells/$reference")
		}
		cfg.ReBAC = runtime.Coordinator
	}
	backend.SetProtectedReader(reader)
	router := chi.NewRouter()
	router.Use(auth.ABACMiddleware(cfg))
	service := aasapi.NewAssetAdministrationShellRepositoryAPIAPIService(t.Context(), backend, nil, false)
	guard := common.NewConditionalGuard(nil)
	for _, r := range controller.NewAssetAdministrationShellRepositoryAPIAPIController(service, "", "off").Routes() {
		if (r.Method == http.MethodPost && r.Pattern == "/query/shells") || r.Method == http.MethodGet && (r.Pattern == "/shells" || r.Pattern == "/shells/$reference" || r.Pattern == "/shells/{aasIdentifier}" || r.Pattern == "/shells/{aasIdentifier}/$reference" || r.Pattern == "/shells/{aasIdentifier}/asset-information" || r.Pattern == "/shells/{aasIdentifier}/submodel-refs") {
			router.Method(r.Method, r.Pattern, guard.Wrap(r.Pattern, r.HandlerFunc))
		}
	}
	return router
}

func checkShellReferenceResponses(ctx context.Context, t *testing.T, router http.Handler) {
	t.Helper()
	padded := "/shells/" + base64.URLEncoding.EncodeToString([]byte(shellReferenceID)) + "/$reference"
	canonical := "/shells/" + common.EncodeString(shellReferenceID) + "/$reference"
	require.NotEqual(t, canonical, padded)
	for _, tc := range []struct {
		actor, path string
		want        int
	}{{"reader", padded, 200}, {"padded", padded, 200}, {"exact", padded, 403}, {"padded", canonical, 403}, {"reader", "/shells/YQ=/$reference", 400}} {
		got := resourceRepresentationRequest(ctx, router, tc.actor, tc.path, "")
		require.Equal(t, tc.want, got.Code, "%s %s: %s", tc.actor, tc.path, got.Body.String())
	}
	for _, tc := range []struct {
		actor, id string
		status    int
	}{
		{"reader", shellReferenceID, 200}, {"exact", shellReferenceID, 200}, {"object", shellReferenceID, 200}, {"object", shellReferenceID + ":other", 403}, {"masked", shellReferenceID, 200}, {"named", shellReferenceID, 200}, {"asset", shellReferenceID, 200},
		{"wrong", shellReferenceID, 404}, {"reader", shellReferenceID + ":missing", 404}, {"exact", shellReferenceID + ":other", 403}, {"ungranted", shellReferenceID, 403},
	} {
		got := resourceRepresentationRequest(ctx, router, tc.actor, "/shells/"+common.EncodeString(tc.id)+"/$reference", "")
		require.Equal(t, tc.status, got.Code, "%s %s: %s", tc.actor, tc.id, got.Body.String())
		if tc.status != http.StatusOK {
			continue
		}
		expected := map[string]any{"type": "ModelReference", "keys": []map[string]string{{"type": "AssetAdministrationShell", "value": tc.id}}}
		body, err := json.Marshal(expected)
		require.NoError(t, err)
		require.JSONEq(t, string(body), got.Body.String())
		etag := got.Header().Get("ETag")
		require.NotEmpty(t, etag)
		same := resourceRepresentationRequest(ctx, router, tc.actor, "/shells/"+common.EncodeString(tc.id)+"/$reference", etag)
		require.Equal(t, http.StatusNotModified, same.Code)
		require.Empty(t, same.Body.Bytes())
	}
}

func TestNormalShellReferenceDecisions(t *testing.T) {
	f := newFixture(t)
	storeShellReferenceFixture(t, f, shellReferenceID, "Primary")
	storeShellReferenceFixture(t, f, shellReferenceID+":other", "Other")
	storeDecoratedAssetFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}})
	doc := shellRuleRepository(t, f.db)
	router := shellReferenceRouter(t, f.db, doc, nil, false)
	checkShellReferenceResponses(ctx, t, router)
	checkShellParentVisibility(t, func(actor, path, tag string) (int, string, []byte) {
		r := resourceRepresentationRequest(ctx, router, actor, path, tag)
		return r.Code, r.Header().Get("ETag"), r.Body.Bytes()
	})
	checkAssetInfo(t, func(actor, path, tag string) (int, string, []byte) {
		r := resourceRepresentationRequest(ctx, router, actor, path, tag)
		return r.Code, r.Header().Get("ETag"), r.Body.Bytes()
	})
	masked := resourceRepresentationRequest(ctx, router, "masked", "/shells/"+common.EncodeString(shellReferenceID), "")
	require.Equal(t, http.StatusForbidden, masked.Code)
}

func TestProtectedShellReferenceUsesOnlyTheBoundResource(t *testing.T) {
	f := newFixture(t)
	storeShellReferenceFixture(t, f, shellReferenceID, "Primary")
	storeShellReferenceFixture(t, f, shellReferenceID+":other", "Other")
	storeDecoratedAssetFixture(t, f)
	seedRootMetadata(t, f, shellReferenceID)
	cfg, _, _, _ := guardedReadFixtureAt(t, f, nil, true)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	doc := shellRuleRepository(t, f.service(t, f.alpha, "alpha"))
	read, err := dbpolicy.OpenReader(ctx, cfg, "aasrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, read.Close()) })
	legacy := shellReferenceRouter(t, f.db, doc, nil, false)
	guarded := shellReferenceRouter(t, f.service(t, f.alpha, "alpha"), doc, read, true)
	checkShellReferenceResponses(ctx, t, guarded)
	checkAssetInfo(t, func(actor, path, tag string) (int, string, []byte) {
		r := resourceRepresentationRequest(ctx, guarded, actor, path, tag)
		return r.Code, r.Header().Get("ETag"), r.Body.Bytes()
	})
	checkDecoratedAssetRole(ctx, t, f)
	checkAssetRole(ctx, t, f)
	checkShellPage(t, func(actor, path, tag string) (int, string, []byte) {
		r := resourceRepresentationRequest(ctx, guarded, actor, path, tag)
		return r.Code, r.Header().Get("ETag"), r.Body.Bytes()
	})
	checkPageRole(ctx, t, f)
	path := "/shells/" + common.EncodeString(shellReferenceID) + "/$reference"
	for _, tc := range []struct{ actor, path string }{{"reader", path}, {"masked", path}, {"wrong", path}, {"reader", "/shells/" + common.EncodeString("missing") + "/$reference"}, {"denied", path}} {
		left := resourceRepresentationRequest(ctx, legacy, tc.actor, tc.path, "")
		right := resourceRepresentationRequest(ctx, guarded, tc.actor, tc.path, "")
		require.Equal(t, left.Code, right.Code)
		requireHTTPBodyParity(t, left, right)
		require.Equal(t, left.Header().Get("ETag"), right.Header().Get("ETag"))
	}
	verifyShellReferenceScope(ctx, t, f, guarded)
	verifyShellReferenceProjection(ctx, t, f)
	checkOptionalSpecificAssetShape(ctx, t, f, legacy, guarded)
	rejectOutsideAssetRoute(ctx, t, doc, guarded)
	checkAmbiguousExternalSubject(ctx, t, f, guarded)
	unqualified := elementReadTestRule("otherModel", "/shells/*", "$sme#value")
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{unqualified}}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(ctx, raw, "unsupported-shell-fragment")
	require.NoError(t, err)
	for _, id := range []string{shellReferenceID, shellReferenceID + ":missing"} {
		got := resourceRepresentationRequest(ctx, guarded, "otherModel", "/shells/"+common.EncodeString(id)+"/$reference", "")
		require.Equal(t, http.StatusServiceUnavailable, got.Code, got.Body.String())
		require.Empty(t, got.Header().Get("ETag"))
	}
}

func verifyShellReferenceScope(ctx context.Context, t *testing.T, f *scopeFixture, router http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, router, "grantee")
	allowed := func(id, tag string) int {
		return resourceRepresentationRequest(ctx, signed, "grantee", "/shells/"+common.EncodeString(id)+"/$reference", tag).Code
	}
	g := rebac.Grant{ObjectType: rebac.TypeAAS, Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "grantee"), SubjectIssuer: issuer, SubjectName: "grantee", CreatedBy: "shell-reference-test"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(shellReferenceID)), &g.ObjectUUID))
	g.ObjectKey = rebac.ResourceKey(g.ObjectType, g.ObjectUUID)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	alpha := f.service(t, f.alpha, "alpha")
	sm := g
	sm.ObjectType = rebac.TypeSubmodel
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(shellReferenceID)), &sm.ObjectUUID))
	sm.ObjectKey = rebac.ResourceKey(sm.ObjectType, sm.ObjectUUID)
	require.True(t, insertGrant(t, alpha, sm))
	require.Equal(t, http.StatusForbidden, allowed(shellReferenceID, ""))
	require.True(t, insertGrant(t, alpha, g))
	got := resourceRepresentationRequest(ctx, signed, "grantee", "/shells/"+common.EncodeString(shellReferenceID)+"/$reference", "")
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	require.Equal(t, http.StatusForbidden, allowed(shellReferenceID+":other", ""))
	tx, err := alpha.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, g))
	require.NoError(t, tx.Commit())
	require.Equal(t, http.StatusForbidden, allowed(shellReferenceID, got.Header().Get("ETag")))
	repo := g
	repo.ObjectKey, repo.ObjectType, repo.ObjectUUID, repo.Relation = "repository:aas", rebac.TypeRepository, "", rebac.RelationAdmin
	require.True(t, insertGrant(t, alpha, repo))
	require.Equal(t, http.StatusOK, allowed(shellReferenceID+":other", ""))
}

func verifyShellReferenceProjection(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	read := f.service(t, f.protected, "alpha")
	for _, tc := range []struct {
		path, identifier, method string
		count                    int
	}{
		{"/shells/" + common.EncodeString(shellReferenceID) + "/$reference", shellReferenceID, http.MethodGet, 1},
		{"/shells/" + base64.URLEncoding.EncodeToString([]byte(shellReferenceID)) + "/$reference", shellReferenceID, http.MethodGet, 1},
		{"/shells/" + common.EncodeString(shellReferenceID) + "===/$reference", shellReferenceID, http.MethodGet, 0},
		{"/shells/" + common.EncodeString(shellReferenceID) + "/$reference", shellReferenceID + ":other", http.MethodGet, 0},
		{"/shells/" + common.EncodeString(shellReferenceID) + "/$reference", shellReferenceID, http.MethodPatch, 0},
		{"/submodels/" + common.EncodeString(shellReferenceID) + "/$reference", shellReferenceID, http.MethodGet, 0},
	} {
		tx, err := read.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": tc.method, "path": tc.path, "identifier": tc.identifier, "elementPath": "", "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}})
		var count int
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_shell_reference")).Select(goqu.COUNT("*")), &count)
		require.Equal(t, tc.count, count)
		if tc.count == 1 {
			var rev int64
			recorderSQL(t, tx, dialect.Select(goqu.Func("basyx_enforcement.read_shell_reference")), &rev)
			require.Positive(t, rev)
			recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_reference")).Select(goqu.COUNT("*")), &count)
			require.Zero(t, count)
			for _, table := range []string{"public.aas", "public.aas_payload", "public.asset_information", "public.resource_revision"} {
				var raw bool
				recorderSQL(t, tx, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, table, "SELECT")), &raw)
				require.False(t, raw, table)
			}
			var private bool
			recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.root_read_access(jsonb,text,boolean)", "EXECUTE")), &private)
			require.False(t, private)
		}
		require.NoError(t, tx.Rollback())
	}
}

func verifyShellServicePair(t *testing.T, f *scopeFixture, issuer string, clients ...environmentReadClient) {
	t.Helper()
	root := "/shells/" + common.EncodeString(shellReferenceID)
	path := root + "/$reference"
	for _, api := range clients {
		verifyShellListProcesses(t, api)
		checkShellIdentifierPages(t, func(actor, body, cursor string) (int, []byte) {
			route := "/query/shells?limit=2"
			if cursor != "" {
				route += "&cursor=" + common.EncodeString(cursor)
			}
			result := api.request(t, actor, http.MethodPost, route, []byte(body), "")
			return result.Status, result.Body
		}, true)
		checkShellPage(t, func(actor, path, tag string) (int, string, []byte) {
			r := api.request(t, actor, http.MethodGet, path, nil, tag)
			return r.Status, r.Header.Get("ETag"), r.Body
		})
		checkAssetInfo(t, func(actor, path, tag string) (int, string, []byte) {
			r := api.request(t, actor, http.MethodGet, path, nil, tag)
			return r.Status, r.Header.Get("ETag"), r.Body
		})
		for _, sub := range []string{"exact", "masked", "asset", "named", "object"} {
			got := api.request(t, sub, http.MethodGet, path, nil, "")
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
			expected := map[string]any{"type": "ModelReference", "keys": []map[string]string{{"type": "AssetAdministrationShell", "value": shellReferenceID}}}
			raw, err := json.Marshal(expected)
			require.NoError(t, err)
			require.JSONEq(t, string(raw), string(got.Body))
			require.NotEmpty(t, got.Header.Get("ETag"))
			same := api.request(t, sub, http.MethodGet, path, nil, got.Header.Get("ETag"))
			require.Equal(t, http.StatusNotModified, same.Status)
			require.Empty(t, same.Body)
		}
		require.Equal(t, http.StatusNotFound, api.request(t, "wrong", http.MethodGet, path, nil, "").Status)
		require.Equal(t, http.StatusForbidden, api.request(t, "stranger", http.MethodGet, path, nil, "").Status)
		direct := api.request(t, "reader", http.MethodGet, root, nil, "")
		require.Equal(t, http.StatusOK, direct.Status, string(direct.Body))
		var shell struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(direct.Body, &shell))
		require.Equal(t, shellReferenceID, shell.ID)
		require.Equal(t, http.StatusForbidden, api.request(t, "exact", http.MethodGet, root, nil, "").Status)
	}
	g := rebac.Grant{ObjectType: rebac.TypeAAS, Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "shellViewer"), SubjectIssuer: issuer, SubjectName: "shellViewer", CreatedBy: "shell-process"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(shellReferenceID)), &g.ObjectUUID))
	g.ObjectKey = rebac.ResourceKey(g.ObjectType, g.ObjectUUID)
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	for _, api := range clients {
		for _, suffix := range []string{"/$reference", "/asset-information", "/submodel-refs?limit=1"} {
			denied := api.request(t, "shellViewer", http.MethodGet, root+suffix, nil, "")
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		}
	}
	primary := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, primary, g))
	for _, api := range clients {
		for _, suffix := range []string{"/$reference", "/asset-information", "/submodel-refs?limit=1"} {
			ok := api.request(t, "shellViewer", http.MethodGet, root+suffix, nil, "")
			require.Equal(t, http.StatusOK, ok.Status, string(ok.Body))
		}
	}
	tx, err := primary.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, g))
	require.NoError(t, tx.Commit())
	for _, api := range clients {
		for _, suffix := range []string{"/$reference", "/asset-information", "/submodel-refs?limit=1"} {
			denied := api.request(t, "shellViewer", http.MethodGet, root+suffix, nil, "")
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
		}
	}
}
