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
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/doug-martin/goqu/v9"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/rlspv"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

const submodelID = "urn:example:rls:technical-data"

var adminDSN string
var submodelPath = "/submodels/" + base64.RawURLEncoding.EncodeToString([]byte(submodelID))
var elementsPath = submodelPath + "/submodel-elements"
var queryPath = elementsPath + "/$query"
var countPath = elementsPath + "/$count"

func TestMain(m *testing.M) {
	if dsn := os.Getenv("RLS_PV_IT_DSN"); dsn != "" {
		adminDSN = dsn
		os.Exit(m.Run())
	}
	runtime := testenv.NewComposeRuntimeOrExit("rls-pv-it", []testenv.PortBinding{
		{Name: "db", EnvVar: "RLS_PV_IT_DB_PORT"},
	})
	adminDSN = runtime.PostgresURL("db", "basyxTestDB")
	os.Exit(testenv.RunComposeTestMain(m, testenv.ComposeTestMainOptions{
		ComposeFile:  "compose.yaml",
		ProjectName:  runtime.ProjectName,
		Env:          runtime.Env(),
		WaitForReady: waitForSeed,
	}))
}

func waitForSeed() error {
	db, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return fmt.Errorf("RLS-PV-TEST-OPEN: %w", err)
	}
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	query, args, err := goqu.Dialect("postgres").From("basyx_rls.viewer_grant").Select(goqu.COUNT("*")).ToSQL()
	if err != nil {
		return fmt.Errorf("RLS-PV-TEST-QUERY: %w", err)
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		var count int
		if err = db.QueryRowContext(ctx, query, args...).Scan(&count); err == nil && count == 2 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("RLS-PV-TEST-SEED: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

type fixture struct {
	admin, reader, broker *sql.DB
	api                   *httptest.Server
	issuer                string
	key                   *rsa.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	f.admin = openDB(t, adminDSN)
	f.reader = openDB(t, loginDSN(t, "rls_demo_reader", "reader-demo-only"))
	f.reader.SetMaxOpenConns(1)
	f.broker = openDB(t, loginDSN(t, "rls_demo_broker", "broker-demo-only"))

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f.key = key
	provider := &oidctest.Server{PublicKeys: []oidctest.PublicKey{
		{PublicKey: key.Public(), KeyID: "rls-test", Algorithm: oidc.RS256},
	}}
	issuer := httptest.NewServer(provider)
	provider.SetIssuer(issuer.URL)
	f.issuer = issuer.URL
	t.Cleanup(issuer.Close)

	execDataset(t, f.admin, goqu.Dialect("postgres").Update("basyx_rls.principal").
		Set(goqu.Record{"issuer": f.issuer}))
	execDataset(t, f.admin, goqu.Dialect("postgres").Update("basyx_rls.viewer_grant").
		Set(goqu.Record{"issuer": f.issuer}))

	verifier, err := auth.NewOIDC(t.Context(), auth.OIDCSettings{
		Providers: []auth.OIDCProviderSettings{{Issuer: f.issuer, Audience: "rls-pv"}},
	})
	require.NoError(t, err)
	store, err := rlspv.NewStore(t.Context(), f.reader, f.broker)
	require.NoError(t, err)
	f.api = httptest.NewServer(rlspv.NewHandler(store, verifier))
	t.Cleanup(f.api.Close)
	return f
}

func openDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	require.NoError(t, db.PingContext(t.Context()))
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func loginDSN(t *testing.T, user, password string) string {
	t.Helper()
	parsed, err := url.Parse(adminDSN)
	require.NoError(t, err)
	parsed.User = url.UserPassword(user, password)
	return parsed.String()
}

type dataset interface{ ToSQL() (string, []any, error) }

func execDataset(t *testing.T, db *sql.DB, query dataset) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
	defer cancel()
	statement, args, err := query.ToSQL()
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, statement, args...)
	require.NoError(t, err)
}

func (f *fixture) token(t *testing.T, subject string, extra map[string]any) string {
	t.Helper()
	claims := map[string]any{"iss": f.issuer, "sub": subject, "aud": "rls-pv",
		"exp": time.Now().Add(time.Minute).Unix()}
	for name, value := range extra {
		claims[name] = value
	}
	data, err := json.Marshal(claims)
	require.NoError(t, err)
	return oidctest.SignIDToken(f.key, "rls-test", oidc.RS256, string(data))
}

func (f *fixture) get(t *testing.T, subject, path string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.api.URL+path, nil)
	require.NoError(t, err)
	if subject != "" {
		request.Header.Set("Authorization", "Bearer "+f.token(t, subject, nil))
	}
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	data, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, string(data)
}

func TestAuthorizationVerticalSlice(t *testing.T) {
	f := newFixture(t)
	path := "/submodels/" + base64.RawURLEncoding.EncodeToString([]byte(submodelID))
	for _, tc := range []struct {
		subject         string
		status          int
		visible, hidden []string
	}{
		{"alice", 200, []string{"Temperature", "75", "ServiceNote", "Bearing", "RestrictedChild"}, []string{"PurchasePrice", "12000", "UnregisteredSecret", "payloadMustNeverLeak"}},
		{"bob", 200, []string{"Temperature", "75", "MaskedReading"}, []string{"ServiceNote", "PurchasePrice", "12000", "888", "RestrictedChild"}},
		{"mallory", 404, nil, []string{"Temperature", "PurchasePrice"}},
		{"unknown", 404, nil, []string{"Temperature"}},
		{"", 401, nil, []string{"Temperature"}},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			status, body := f.get(t, tc.subject, path)
			require.Equal(t, tc.status, status, body)
			for _, value := range tc.visible {
				require.Contains(t, body, value)
			}
			for _, value := range tc.hidden {
				require.NotContains(t, body, value)
			}
		})
	}
	t.Run("hidden values cannot select or count", func(t *testing.T) {
		status, body := f.get(t, "bob", countPath+"?idShort=PurchasePrice")
		require.Equal(t, 200, status)
		require.JSONEq(t, `{"count":0}`, body)
		status, body = f.get(t, "bob", countPath+"?idShort=MaskedReading&minValue=1")
		require.Equal(t, 200, status)
		require.JSONEq(t, `{"count":0}`, body)
		status, body = f.get(t, "alice", countPath+"?idShort=MaskedReading&minValue=1")
		require.Equal(t, 200, status)
		require.JSONEq(t, `{"count":1}`, body)
	})
	t.Run("revocation and pool reuse", func(t *testing.T) {
		execDataset(t, f.admin, goqu.Dialect("postgres").Delete("basyx_rls.viewer_grant").
			Where(goqu.Ex{"subject": "bob"}))
		t.Cleanup(func() {
			query := goqu.Dialect("postgres").Insert("basyx_rls.viewer_grant").
				Rows(goqu.Record{"issuer": f.issuer, "subject": "bob",
					"resource_id": "10000000-0000-0000-0000-000000000001"})
			execDataset(t, f.admin, query)
		})
		status, body := f.get(t, "bob", path)
		require.Equal(t, 404, status, body)
		status, body = f.get(t, "alice", path)
		require.Equal(t, 200, status, body)
		require.Contains(t, body, "ServiceNote")
		var count int
		query, args, err := goqu.Dialect("postgres").From("aas_read.elements").Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		require.NoError(t, f.reader.QueryRowContext(t.Context(), query, args...).Scan(&count))
		require.Zero(t, count, "a reused connection must have no authorization without a bound transaction")
	})
}

func TestDatabaseBoundary(t *testing.T) {
	f := newFixture(t)
	for _, table := range []string{"public.submodel", "public.submodel_element", "public.property_element",
		"public.submodel_payload", "basyx_rls.resource", "basyx_rls.principal", "basyx_rls.request_context", "basyx_rls.viewer_grant"} {
		t.Run(table, func(t *testing.T) {
			query, args, err := goqu.Dialect("postgres").From(table).Select(goqu.Star()).Limit(1).ToSQL()
			require.NoError(t, err)
			rows, err := f.reader.QueryContext(t.Context(), query, args...)
			if rows != nil {
				require.NoError(t, rows.Close())
			}
			require.Error(t, err, "reader must not select raw storage")
		})
	}
	t.Run("reader cannot bind an identity", func(t *testing.T) {
		query, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_rls.bind_request", 1, "1", f.issuer, "alice")).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.reader.ExecContext(t.Context(), query, args...)
		require.Error(t, err)
	})
	t.Run("writable settings are not identity", func(t *testing.T) {
		tx, err := f.reader.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		query, args, err := goqu.Dialect("postgres").Select(
			goqu.Func("set_config", "basyx.user", "alice", true),
			goqu.Func("set_config", "basyx.tenant", "Acme", true),
		).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
		query, args, err = goqu.Dialect("postgres").From("aas_read.elements").Select(goqu.COUNT("*")).ToSQL()
		require.NoError(t, err)
		var count int
		require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&count))
		require.Zero(t, count)
	})
	t.Run("privileged service login is rejected", func(t *testing.T) {
		_, err := rlspv.NewStore(t.Context(), f.admin, f.broker)
		require.Error(t, err)
	})
	t.Run("views cannot be used for writes", func(t *testing.T) {
		query, args, err := goqu.Dialect("postgres").Update("aas_read.elements").
			Set(goqu.Record{"value": "stolen"}).ToSQL()
		require.NoError(t, err)
		_, err = f.reader.ExecContext(t.Context(), query, args...)
		require.Error(t, err)
	})
}

func TestOIDCAndRequestValidation(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"wrong audience", map[string]any{"aud": "other"}},
		{"expired", map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}},
		{"wrong issuer", map[string]any{"iss": "https://other.invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.api.URL+"/submodels", nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", "Bearer "+f.token(t, "alice", tc.claims))
			response, err := http.DefaultClient.Do(request)
			require.NoError(t, err)
			defer func() { require.NoError(t, response.Body.Close()) }()
			require.Equal(t, 401, response.StatusCode)
		})
	}
	for _, path := range []string{queryPath + "?minValue=not-a-number", queryPath + "?unknown=x",
		"/submodels/not-base64!", queryPath + "?idShort=" + url.QueryEscape(strings.Repeat("x", 129))} {
		status, body := f.get(t, "alice", path)
		require.Equal(t, 400, status, body)
	}
}
