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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	sme "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	smcontroller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const protectedMutationSM = "urn:test:protected:mutation:A"
const protectedMutationPath = "Reading"

const protectedMutationPolicy = `{"AllAccessPermissionRules":{"rules":[{
  "ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["UPDATE"],"ACCESS":"ALLOW"},
  "OBJECTS":[{"ROUTE":"/submodels/*"}],
  "FORMULA":{"$and":[
    {"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"writer"}]},
    {"$or":[
      {"$eq":[{"$field":"$sme.Reading#value"},{"$strVal":"old"}]},
      {"$eq":[{"$field":"$sme.Reading#value"},{"$strVal":"next"}]},
      {"$eq":[{"$field":"$sme.Reading#value"},{"$strVal":"tentative"}]}
    ]}
  ]},
  "FILTER":{"FRAGMENT":"$sme#value","CONDITION":{"$boolean":false}}
},{
  "ACL":{"ATTRIBUTES":[{"CLAIM":"sub"}],"RIGHTS":["UPDATE"],"ACCESS":"ALLOW"},
  "OBJECTS":[{"ROUTE":"/submodels/*"}],
  "FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"resetter"}]}
}]}}`

func TestProtectedStringPropertyMutation(t *testing.T) {
	f := newFixture(t)
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	keys, err := json.Marshal(map[string]string{f.protected: hex.EncodeToString(key)})
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "keys.json")
	require.NoError(t, os.WriteFile(keyFile, keys, 0600))
	f.bindingKeysPath = keyFile
	scopes := f.split()
	scopes[0].ProtectedWriters = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	elementID := seedProtectedMutation(t, f.db)
	router := chi.NewRouter()
	router.MethodFunc(http.MethodPatch, "/submodels/{submodelIdentifier}/submodel-elements/{idShortPath}/$value", func(http.ResponseWriter, *http.Request) {})
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", router, "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(protectedMutationPolicy), "integration-test")
	require.NoError(t, err)
	writer := f.service(t, f.protected, "alpha")

	version, err := runProtectedMutation(t, writer, key, "writer", `"next"`, `"next"`)
	require.NoError(t, err)
	require.Zero(t, version.Previous)
	require.Positive(t, version.Current)
	assertProtectedValue(t, f.db, elementID, "next", version.Current)
	for _, test := range []struct{ name, subject, signed, submitted string }{
		{"denied subject", "viewer", `"change"`, `"change"`},
		{"denied prospective value", "writer", `"blocked"`, `"blocked"`},
		{"body differs from signed bytes", "writer", `"next"`, ` "next"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := runProtectedMutation(t, writer, key, test.subject, test.signed, test.submitted)
			require.True(t, common.IsErrDenied(err), "%v", err)
			assertProtectedValue(t, f.db, elementID, "next", version.Current)
		})
	}
	_, err = runProtectedMutation(t, writer, key, "writer", "42", "42")
	require.True(t, common.IsErrBadRequest(err), "%v", err)
	assertProtectedValue(t, f.db, elementID, "next", version.Current)

	tx, err := writer.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindProtectedMutation(t.Context(), t, tx, key, "writer", `"tentative"`)
	tentative, err := sme.PatchProtectedPropertyValue(t.Context(), tx, protectedMutationSM, protectedMutationPath, json.RawMessage(`"tentative"`))
	require.NoError(t, err)
	require.Equal(t, version.Current, tentative.Previous)
	require.NoError(t, tx.Rollback())
	assertProtectedValue(t, f.db, elementID, "next", version.Current)

	_, err = runProtectedMutation(t, writer, key, "writer", "null", "null")
	require.True(t, common.IsErrDenied(err), "%v", err)
	cleared, err := runProtectedMutation(t, writer, key, "resetter", "null", "null")
	require.NoError(t, err)
	require.Equal(t, version.Current, cleared.Previous)
	var clearedValue sql.NullString
	require.NoError(t, readRow(t, f.db, dialect.From("property_element").Select("value_text").Where(goqu.C("id").Eq(elementID)), &clearedValue))
	require.False(t, clearedValue.Valid)
	etagRevision := checkProtectedMutationConditions(t, f, publisher, key, cleared.Current)
	row := goqu.Dialect("postgres").Update("property_element").Set(goqu.Record{"value_text": "blocked"}).Where(goqu.C("id").Eq(elementID))
	query, args, err := row.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	_, err = runProtectedMutation(t, writer, key, "writer", `"next"`, `"next"`)
	require.True(t, common.IsErrDenied(err), "%v", err)
	assertProtectedValue(t, f.db, elementID, "blocked", etagRevision)
}

func checkProtectedMutationConditions(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, key []byte, previous int64) int64 {
	t.Helper()
	cfg := &common.Config{PolicyEnforcementEnabled: true, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"}}
	cfg.Server.ConditionalRequests.RequireIfMatch = true
	writer := normalProtectedWriter(t, f, cfg, key)
	backend, err := smpersistence.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
	require.NoError(t, err)
	verifyProtectedRecordingProfiles(t, backend, writer, cfg)
	require.NoError(t, backend.SetProtectedWriter(writer, cfg))
	guard := common.NewConditionalGuard(cfg)
	router := chi.NewRouter()
	router.Use(auth.ABACMiddleware(auth.ABACSettings{Enabled: true, ModelProvider: publisher}))
	service := smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend)
	for _, route := range smcontroller.NewSubmodelRepositoryAPIAPIController(service, "", "off").Routes() {
		router.Method(route.Method, route.Pattern, guard.Wrap(route.Pattern, route.HandlerFunc))
	}
	ref := conditional.Ref(conditional.KindSubmodel, protectedMutationSM)
	path := "/submodels/" + base64.URLEncoding.EncodeToString([]byte(protectedMutationSM)) + "/submodel-elements/Reading/$value"
	apply := func(subject, raw, tag string) *httptest.ResponseRecorder {
		ctx := context.WithValue(common.ContextWithConfig(t.Context(), cfg), auth.ClaimsKey, auth.Claims{"sub": subject})
		request := httptest.NewRequestWithContext(ctx, http.MethodPatch, path, bytes.NewBufferString(raw))
		if tag != "" {
			request.Header.Set("If-Match", tag)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	freshTag := conditional.ConcurrencyETag(ref, previous)
	require.Equal(t, http.StatusForbidden, apply("viewer", `"fresh"`, freshTag).Code)
	denied := apply("writer", `"next"`, freshTag)
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	require.Contains(t, denied.Body.String(), "403 Denied")
	require.Equal(t, http.StatusPreconditionRequired, apply("resetter", `"fresh"`, "").Code)
	require.Equal(t, http.StatusPreconditionFailed, apply("resetter", `"fresh"`, conditional.ConcurrencyETag(ref, 0)).Code)
	t.Run("recording enabled after startup", func(t *testing.T) {
		saved := history.ActiveConfig()
		history.Configure(history.Config{Mode: history.ModeAudit})
		defer history.Configure(saved)
		rejected := apply("resetter", `"old"`, freshTag)
		require.Equal(t, http.StatusInternalServerError, rejected.Code)
		require.Contains(t, rejected.Body.String(), "SMREPO-PROTECTEDPATCH-RECORDING")
	})
	before, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.True(t, exists)
	require.Equal(t, previous, before)
	reset := apply("resetter", `"old"`, freshTag)
	require.Equal(t, http.StatusNoContent, reset.Code, reset.Body.String())
	got := apply("writer", `"next"`, reset.Header().Get("ETag"))
	require.Equal(t, http.StatusNoContent, got.Code, got.Body.String())
	assertDirectPropertyValuePostStateDenials(t, f, apply, got.Header().Get("ETag"), conditional.ConcurrencyETag(ref, 0))
	current, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.True(t, exists)
	require.Greater(t, current, previous)
	require.Equal(t, conditional.ConcurrencyETag(ref, current), got.Header().Get("ETag"))
	return current
}

func assertDirectPropertyValuePostStateDenials(t *testing.T, f *scopeFixture,
	apply func(string, string, string) *httptest.ResponseRecorder, currentTag, staleTag string,
) {
	t.Helper()
	sequence := dialect.From("public.basyx_resource_revision_seq").Select("last_value")
	var before, after int64
	require.NoError(t, readRow(t, f.db, sequence, &before))
	for _, tag := range []string{currentTag, staleTag} {
		denied := apply("writer", `"blocked"`, tag)
		requirePropertyValuePostStateDenial(t, denied.Code, denied.Header(), denied.Body.Bytes())
	}
	permitted := apply("writer", `"old"`, staleTag)
	require.Equal(t, http.StatusPreconditionFailed, permitted.Code, permitted.Body.String())
	require.NoError(t, readRow(t, f.db, sequence, &after))
	require.Equal(t, before, after)
}

func requirePropertyValuePostStateDenial(t *testing.T, status int, header http.Header, body []byte) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, status, string(body))
	require.Empty(t, header.Get("ETag"))
	require.Equal(t, []map[string]any{{
		"code":          "500",
		"correlationId": "SMREPO-500-PatchSubmodelElementByPathValueOnlySubmodelRepo-InternalServerError-UpdateSubmodelElementValueOnly",
		"messageType":   "Error",
		"text":          "403 Denied: SMREPO-UPDSME-ABACDENIED Updated submodel element is not accessible under ABAC constraints",
	}}, batchValueMessages(t, body))
}

func normalProtectedWriter(t *testing.T, f *scopeFixture, cfg *common.Config, key []byte) *dbpolicy.Writer {
	t.Helper()
	dsn := f.url
	dsn.User = url.UserPassword(f.protected, "scope-integration")
	t.Setenv("RLS_PV_PROTECTED_WRITER_DSN", dsn.String())
	keyPath := filepath.Join(t.TempDir(), "writer-key")
	require.NoError(t, os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0600))
	t.Setenv("RLS_PV_WRITER_BINDING_KEY_FILE", keyPath)
	writer, err := dbpolicy.OpenWriter(t.Context(), cfg, "submodelrepositoryservice")
	require.NoError(t, err)
	require.NotNil(t, writer)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	return writer
}

func verifyProtectedRecordingProfiles(t *testing.T, backend *smpersistence.SubmodelDatabase, writer *dbpolicy.Writer, cfg *common.Config) {
	t.Helper()
	for _, test := range []struct {
		name   string
		enable func(*common.Config)
	}{
		{"history", func(c *common.Config) { c.History.Mode = history.ModeAudit }},
		{"evidence", func(c *common.Config) { c.History.Evidence.Enabled = true }},
		{"event feed", func(c *common.Config) { c.Eventing.Feed.Enabled = true }},
		{"transactional Kafka outbox", func(c *common.Config) {
			c.Eventing.Enabled = true
			c.Eventing.OutboxEnabled = true
			c.Eventing.Sinks = []string{"kafka"}
		}},
	} {
		t.Run(test.name+" requires recorder", func(t *testing.T) {
			incompatible := *cfg
			test.enable(&incompatible)
			require.ErrorContains(t, backend.SetProtectedWriter(writer, &incompatible), "SMREPO-PROTECTEDPATCH-RECORDING")
		})
	}
}

func TestPropertyValueOnlyWriteFormulaScope(t *testing.T) {
	f := newFixture(t)
	id := seedProtectedMutation(t, f.db)
	backend, err := smpersistence.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
	require.NoError(t, err)
	service := smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend)
	router := smcontroller.NewRouter(smcontroller.NewSubmodelRepositoryAPIAPIController(service, "", "off"))
	path := "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value"
	for _, test := range []struct {
		name, field, match, requested string
		status                        int
	}{
		{"sibling satisfies unqualified formula", "$sme#value", "next", "another", http.StatusNoContent},
		{"prospective value denied", "$sme.Reading#value", "another", "blocked", http.StatusInternalServerError},
		{"prior value denied", "$sme.Reading#value", "next", "next", http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			var formula grammar.LogicalExpression
			predicate, err := json.Marshal(map[string]any{"$eq": []any{map[string]string{"$field": test.field}, map[string]string{"$strVal": test.match}}})
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(predicate, &formula))
			ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}})
			ctx = auth.WithQueryFilter(ctx, &auth.QueryFilter{Formula: &formula, FormulasByRight: map[grammar.RightsEnum]grammar.LogicalExpression{grammar.RightsEnumUPDATE: formula}})
			body, err := json.Marshal(test.requested)
			require.NoError(t, err)
			req := httptest.NewRequestWithContext(ctx, http.MethodPatch, path, bytes.NewReader(body))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, test.status, response.Code, response.Body.String())
			var stored string
			require.NoError(t, readRow(t, f.db, dialect.From("property_element").Select("value_text").Where(goqu.C("id").Eq(id)), &stored))
			require.Equal(t, "another", stored)
			if test.status != http.StatusNoContent {
				require.Contains(t, response.Body.String(), "403 Denied")
			}
		})
	}
}

func seedProtectedMutation(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	d := goqu.Dialect("postgres")
	insertID := func(ds *goqu.InsertDataset) int64 {
		t.Helper()
		query, args, err := ds.Returning("id").Prepared(true).ToSQL()
		require.NoError(t, err)
		var id int64
		require.NoError(t, db.QueryRowContext(t.Context(), query, args...).Scan(&id))
		return id
	}
	sm := insertID(d.Insert("submodel").Rows(goqu.Record{"submodel_identifier": protectedMutationSM, "id_short": "Test"}))
	property := func(path, value string) int64 {
		id := insertID(d.Insert("submodel_element").Rows(goqu.Record{"submodel_id": sm, "id_short": path, "idshort_path": path, "model_type": int(types.ModelTypeProperty)}))
		return insertID(d.Insert("property_element").Rows(goqu.Record{"id": id, "value_type": int(types.DataTypeDefXSDString), "value_text": value}))
	}
	property("Sibling", "next")
	return property(protectedMutationPath, "old")
}

func assertProtectedValue(t *testing.T, db *sql.DB, id int64, value string, revision int64) {
	t.Helper()
	var stored string
	require.NoError(t, readRow(t, db, dialect.From("property_element").Select("value_text").Where(goqu.C("id").Eq(id)), &stored))
	require.Equal(t, value, stored)
	current, exists := testenv.ResourceRevision(t, db, "submodel", protectedMutationSM)
	require.True(t, exists)
	require.Equal(t, revision, current)
}

func runProtectedMutation(t *testing.T, db *sql.DB, key []byte, subject, signed, submitted string) (sme.PropertyMutationRevision, error) {
	t.Helper()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindProtectedMutation(ctx, t, tx, key, subject, signed)
	version, err := sme.PatchProtectedPropertyValue(ctx, tx, protectedMutationSM, protectedMutationPath, json.RawMessage(submitted))
	if err != nil {
		return sme.PropertyMutationRevision{}, err
	}
	return version, conditional.CommitProtectedUpdate(ctx, tx, conditional.Ref(conditional.KindSubmodel, protectedMutationSM), version.Previous, version.Current)
}

func bindProtectedMutation(ctx context.Context, t *testing.T, tx *sql.Tx, key []byte, subject, raw string) {
	t.Helper()
	query, args, err := dialect.Select(goqu.Func("basyx_enforcement.request_challenge")).Prepared(true).ToSQL()
	require.NoError(t, err)
	var challenge string
	require.NoError(t, tx.QueryRowContext(ctx, query, args...).Scan(&challenge))
	digest := sha256.Sum256([]byte(raw))
	body, err := json.Marshal(map[string]any{
		"method": "PATCH", "path": "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value",
		"scope": "alpha", "challenge": challenge, "subjectKeys": []string{}, "claims": map[string]string{"sub": subject},
		"identifier": protectedMutationSM, "elementPath": protectedMutationPath, "mutationHash": hex.EncodeToString(digest[:]),
	})
	require.NoError(t, err)
	mac := hmac.New(sha256.New, key)
	_, err = mac.Write(body)
	require.NoError(t, err)
	query, args, err = dialect.Select(goqu.Func("set_config", "basyx_enforcement.body", string(body), true),
		goqu.Func("set_config", "basyx_enforcement.mac", hex.EncodeToString(mac.Sum(nil)), true)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, query, args...)
	require.NoError(t, err)
}
