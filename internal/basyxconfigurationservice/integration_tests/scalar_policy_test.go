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
	"slices"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/stretchr/testify/require"
)

func TestIndexedValuePolicyPreservesExistingTextRendering(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "scalar_equality_data"))
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	var id int64
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq("urn:scalar:a")), &id))
	for _, zone := range []string{"UTC", "Europe/Berlin"} {
		t.Run(zone, func(t *testing.T) {
			tx, err := f.db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			query, args, err := dialect.Select(goqu.Func("pg_catalog.set_config", "TimeZone", zone, true)).Prepared(true).ToSQL()
			require.NoError(t, err)
			_, err = tx.ExecContext(t.Context(), query, args...)
			require.NoError(t, err)
			for _, tc := range []struct {
				want  string
				found bool
			}{
				{"alpha", true}, {"translated", true}, {"12.340", true}, {"12.34", false}, {"false", true}, {"FALSE", false},
				{"08:09:10.25", true}, {"2024-06-13", true}, {"2024-06-13T08:09:10Z", true},
				{"2024-06-13 08:09:10+00", false}, {"2024-06-13 10:09:10+02", false},
				{"benchmark-value", false}, {"not-present", false}, {"other-model-only", false}, {"", false},
			} {
				query, args, err := dialect.Select(goqu.Func("basyx_enforcement.submodel_has_value", id, tc.want)).Prepared(true).ToSQL()
				require.NoError(t, err)
				var got bool
				require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&got))
				require.Equal(t, tc.found, got, "%s in %s", tc.want, zone)
			}
		})
	}
}

func TestValueIndexFollowsOwningSubmodelAndRollsBack(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "scalar_equality_data"))
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, f.executeFixture(t.Context(), tx, "change_scalar_ownership"))
	assertSemanticOwner := func(tx *sql.Tx, model string) {
		t.Helper()
		for _, suffix := range []string{"a", "b"} {
			id := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq("urn:scalar:" + suffix))
			fields := goqu.Func("jsonb_build_object", goqu.Cast(goqu.V("submodel_id"), "text"), id)
			const formula = `{"$eq":[{"$field":"$sme#semanticId.keys[].value"},{"$strVal":"urn:semantic:original"}]}`
			q, args, err := dialect.Select(goqu.Func("basyx_enforcement.policy_expression", formula, "{}", fields)).Prepared(true).ToSQL()
			require.NoError(t, err)
			var found bool
			require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&found))
			require.Equal(t, model == suffix, found)
		}
	}
	assertSemanticOwner(tx, "b")
	assertOwners := func(tx *sql.Tx, a, b []string) {
		t.Helper()
		for suffix, values := range map[string][]string{"a": a, "b": b} {
			id := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq("urn:scalar:" + suffix))
			for _, value := range []string{"alpha", "moved", "translated", "changed", "other-model-only"} {
				query, args, err := dialect.Select(goqu.Func("basyx_enforcement.submodel_has_value", id, value)).Prepared(true).ToSQL()
				require.NoError(t, err)
				var found bool
				require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(&found))
				require.Equal(t, slices.Contains(values, value), found, "%s in %s", value, suffix)
			}
		}
	}
	assertOwners(tx, nil, []string{"moved", "changed"})
	require.NoError(t, tx.Rollback())
	readTx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	require.NoError(t, err)
	defer func() { _ = readTx.Rollback() }()
	assertOwners(readTx, []string{"alpha", "translated"}, []string{"other-model-only"})
	assertSemanticOwner(readTx, "a")
}

func TestSupplementalKeyMovesFollowReferenceOwnership(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"collection_data", "supplemental_semantic_keys"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	check := func(tx *sql.Tx, moved bool) {
		t.Helper()
		for _, model := range []string{collectionIdentifier, "urn:test:supplemental:other"} {
			owner := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(model))
			for _, value := range []string{"urn:test:supplemental:0:1", "urn:test:supplemental:1:0"} {
				var found bool
				recorderSQL(t, tx, dialect.Select(goqu.Func("basyx_enforcement.submodel_has_semantic_key", owner, value, true)), &found)
				require.Equal(t, (model == collectionIdentifier) != moved, found, "%s in %s", value, model)
			}
		}
	}
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	check(tx, false)
	require.NoError(t, f.executeFixture(t.Context(), tx, "move_supplemental_keys"))
	check(tx, true)
	require.NoError(t, tx.Rollback())
	read, err := f.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	require.NoError(t, err)
	defer func() { _ = read.Rollback() }()
	check(read, false)
}
