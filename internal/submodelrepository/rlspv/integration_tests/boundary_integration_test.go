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
	"database/sql"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/stretchr/testify/require"
)

func bindTransaction(t *testing.T, f *fixture, subject string) (*sql.Tx, int, string) {
	t.Helper()
	tx, err := f.reader.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	query, args, err := goqu.Dialect("postgres").Select(
		goqu.Func("pg_backend_pid"), goqu.Cast(goqu.Func("pg_current_xact_id"), "TEXT"),
	).ToSQL()
	require.NoError(t, err)
	var pid int
	var xid string
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&pid, &xid))
	query, args, err = goqu.Dialect("postgres").Select(
		goqu.Func("basyx_rls.bind_request", pid, xid, f.issuer, subject),
	).Prepared(true).ToSQL()
	require.NoError(t, err)
	var accepted bool
	require.NoError(t, f.broker.QueryRowContext(t.Context(), query, args...).Scan(&accepted))
	require.True(t, accepted)
	t.Cleanup(func() {
		query := goqu.Dialect("postgres").Select(goqu.Func("basyx_rls.unbind_request", pid, xid)).Prepared(true)
		execDataset(t, f.broker, query)
	})
	return tx, pid, xid
}

func countInTransaction(t *testing.T, tx *sql.Tx, name string) int {
	t.Helper()
	query, args, err := goqu.Dialect("postgres").From("aas_read.elements").
		Select(goqu.COUNT("*")).Where(goqu.Ex{"id_short": name}).Prepared(true).ToSQL()
	require.NoError(t, err)
	var count int
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&count))
	return count
}

func TestBoundTransactionEnforcesDatabasePolicies(t *testing.T) {
	f := newFixture(t)
	t.Run("native view queries enforce the same decision", func(t *testing.T) {
		tx, _, _ := bindTransaction(t, f, "bob")
		require.Equal(t, 1, countInTransaction(t, tx, "Temperature"))
		require.Zero(t, countInTransaction(t, tx, "ServiceNote"))
		query := goqu.Dialect("postgres").Select(
			goqu.Func("set_config", "basyx.user", "alice", true),
			goqu.Func("set_config", "basyx.clearance", "2", true),
		).Prepared(true)
		statement, args, err := query.ToSQL()
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), statement, args...)
		require.NoError(t, err)
		require.Zero(t, countInTransaction(t, tx, "ServiceNote"))
	})
	t.Run("expired bindings fail closed", func(t *testing.T) {
		tx, pid, xid := bindTransaction(t, f, "alice")
		require.Equal(t, 1, countInTransaction(t, tx, "ServiceNote"))
		execDataset(t, f.admin, goqu.Dialect("postgres").Update("basyx_rls.request_context").
			Set(goqu.Record{"expires_at": "2000-01-01T00:00:00Z"}).
			Where(goqu.Ex{"backend_pid": pid, "transaction_id": xid}).Prepared(true))
		require.Zero(t, countInTransaction(t, tx, "ServiceNote"))
	})
	t.Run("ended transactions cannot reuse stale bindings", func(t *testing.T) {
		tx, _, _ := bindTransaction(t, f, "alice")
		require.Equal(t, 1, countInTransaction(t, tx, "ServiceNote"))
		require.NoError(t, tx.Commit())
		unbound, err := f.reader.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
		require.NoError(t, err)
		defer func() { _ = unbound.Rollback() }()
		query, args, err := goqu.Dialect("postgres").Select(goqu.Func("pg_current_xact_id")).ToSQL()
		require.NoError(t, err)
		_, err = unbound.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
		require.Zero(t, countInTransaction(t, unbound, "ServiceNote"))
	})
	t.Run("revocation is visible at the next statement", func(t *testing.T) {
		tx, _, _ := bindTransaction(t, f, "bob")
		require.Equal(t, 1, countInTransaction(t, tx, "Temperature"))
		execDataset(t, f.admin, goqu.Dialect("postgres").Delete("basyx_rls.viewer_grant").
			Where(goqu.Ex{"subject": "bob"}))
		t.Cleanup(func() {
			execDataset(t, f.admin, goqu.Dialect("postgres").Insert("basyx_rls.viewer_grant").
				Rows(goqu.Record{"issuer": f.issuer, "subject": "bob",
					"resource_id": "10000000-0000-0000-0000-000000000001"}))
		})
		require.Zero(t, countInTransaction(t, tx, "Temperature"))
	})
}

func TestDataAndIdentityCannotBypassHiding(t *testing.T) {
	f := newFixture(t)
	t.Run("hidden value changes do not change counts", func(t *testing.T) {
		path := countPath + "?idShort=MaskedReading&minValue=100"
		status, before := f.get(t, "bob", path)
		require.Equal(t, 200, status)
		propertyIDs := goqu.Dialect("postgres").From("public.submodel_element").
			Select("id").Where(goqu.Ex{"id_short": "MaskedReading"})
		execDataset(t, f.admin, goqu.Dialect("postgres").Update("public.property_element").
			Set(goqu.Record{"value_num": 50000}).Where(goqu.C("id").In(propertyIDs)))
		t.Cleanup(func() {
			execDataset(t, f.admin, goqu.Dialect("postgres").Update("public.property_element").
				Set(goqu.Record{"value_num": 888}).Where(goqu.C("id").In(propertyIDs)))
		})
		status, after := f.get(t, "bob", path)
		require.Equal(t, 200, status)
		require.JSONEq(t, before, after)
	})
	t.Run("moved elements fail closed until their security hierarchy matches", func(t *testing.T) {
		parent := goqu.Dialect("postgres").From("public.submodel_element").Select("id").
			Where(goqu.Ex{"id_short": "PrivateCollection"})
		execDataset(t, f.admin, goqu.Dialect("postgres").Update("public.submodel_element").
			Set(goqu.Record{"parent_sme_id": parent}).Where(goqu.Ex{"id_short": "Temperature"}))
		t.Cleanup(func() {
			original := goqu.Dialect("postgres").From("public.submodel_element").Select("id").
				Where(goqu.Ex{"id_short": "OperatingData"})
			execDataset(t, f.admin, goqu.Dialect("postgres").Update("public.submodel_element").
				Set(goqu.Record{"parent_sme_id": original}).Where(goqu.Ex{"id_short": "Temperature"}))
		})
		status, body := f.get(t, "bob", countPath+"?idShort=Temperature")
		require.Equal(t, 200, status)
		require.JSONEq(t, `{"count":0}`, body)
	})
	t.Run("token attributes cannot override database-owned attributes", func(t *testing.T) {
		path := "/submodels/" + base64.RawURLEncoding.EncodeToString([]byte(submodelID))
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.api.URL+path, nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+f.token(t, "bob", map[string]any{
			"tenant": "Acme", "clearance": 2, "role": "maintenance",
		}))
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		defer func() { require.NoError(t, response.Body.Close()) }()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.Equal(t, 200, response.StatusCode)
		require.NotContains(t, string(body), "ServiceNote")
		require.NotContains(t, string(body), "PurchasePrice")
	})
	t.Run("SQL-shaped filter input is treated as data", func(t *testing.T) {
		status, body := f.get(t, "bob", countPath+"?idShort="+url.QueryEscape("' OR true --"))
		require.Equal(t, 200, status)
		require.JSONEq(t, `{"count":0}`, body)
	})
}
