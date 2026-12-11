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
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestShellReferenceKeyOwnerFollowsCanonicalParent(t *testing.T) {
	f := newFixture(t)
	storeShellReferenceFixture(t, f, "urn:links:one", "One")
	storeShellReferenceFixture(t, f, "urn:links:two", "Two")
	var first, second, ref, key int64
	var stamp time.Time
	for name, id := range map[string]*int64{"urn:links:one": &first, "urn:links:two": &second} {
		require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(name)), id))
	}
	refs := goqu.T("aas_submodel_reference")
	keys := goqu.T("aas_submodel_reference_key")
	require.NoError(t, readRow(t, f.db, dialect.From(refs).Select("id").Where(goqu.C("aas_id").Eq(first)).Order(goqu.C("id").Asc()).Limit(1), &ref))
	require.NoError(t, readRow(t, f.db, dialect.From(keys).Select("id", "db_updated_at").Where(goqu.C("reference_id").Eq(ref)).Limit(1), &key, &stamp))
	require.NoError(t, f.migrate(t, f.split()...))
	current := dialect.From(keys).Select("policy_aas_id", "db_updated_at").Where(goqu.C("id").Eq(key))
	check := func(expected int64) {
		t.Helper()
		var owner int64
		var now time.Time
		require.NoError(t, readRow(t, f.db, current, &owner, &now))
		require.Equal(t, expected, owner)
		require.True(t, stamp.Equal(now))
	}
	check(first)
	set := func(ds *goqu.UpdateDataset) error {
		t.Helper()
		q, args, err := ds.Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		return err
	}
	require.True(t, common.IsPostgresErrorCode(set(dialect.Update(keys).Set(goqu.Record{"policy_aas_id": second}).Where(goqu.C("id").Eq(key))), "23503"))
	require.NoError(t, set(dialect.Update(refs).Set(goqu.Record{"aas_id": second}).Where(goqu.C("id").Eq(ref))))
	check(second)
}
