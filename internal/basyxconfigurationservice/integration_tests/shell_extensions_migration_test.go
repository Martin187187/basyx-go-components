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
	"fmt"
	"testing"

	"github.com/doug-martin/goqu/v9"
	aasdb "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func TestHistoricShellExtensionsAreCheckedBeforeCutoverAndOnResume(t *testing.T) {
	f := newFixture(t)
	const shell = "urn:fixture:cutover:shell"
	const valid = `[{"name":"tag","valueType":"xs:string","value":"synthetic"}]`
	storeShellReferenceFixture(t, f, shell, "First")
	storeShellReferenceFixture(t, f, shell+":peer", "Second")
	reader, err := aasdb.NewAssetAdministrationShellDatabaseFromDB(f.db, "off")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	set := func(name, raw string) int64 {
		t.Helper()
		var id int64
		require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(name)), &id))
		query, args, queryErr := dialect.Update(goqu.S("public").Table("aas_payload")).Set(goqu.Record{"extensions_payload": goqu.Cast(goqu.V(raw), "jsonb")}).Where(goqu.C("aas_id").Eq(id)).Prepared(true).ToSQL()
		require.NoError(t, queryErr)
		changed, execErr := f.db.ExecContext(t.Context(), query, args...)
		require.NoError(t, execErr)
		n, rowsErr := changed.RowsAffected()
		require.NoError(t, rowsErr)
		require.EqualValues(t, 1, n)
		return id
	}
	state := func(want string) {
		t.Helper()
		var mode string
		var digest sql.NullString
		require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state", "enforcement_manifest_hash"), &mode, &digest))
		require.Equal(t, want, mode)
		require.Equal(t, want != common.EnforcementLegacy, digest.Valid)
	}
	first := set(shell, `{"private":"fixture-marker"}`)
	set(shell+":peer", `[{"value":"missing name"}]`)
	_, err = reader.GetAssetAdministrationShellByID(ctx, shell)
	require.ErrorContains(t, err, "PARSEEXTENSIONS")
	err = f.migrate(t, f.split()...)
	require.ErrorContains(t, err, "BASYXCFG-SHELLEXTENSIONS-INVALID 2 Shell extension payload(s)")
	require.ErrorContains(t, err, fmt.Sprintf("aas_payload.aas_id=%d", first))
	require.NotContains(t, err.Error(), "fixture-marker")
	state(common.EnforcementLegacy)

	set(shell, valid)
	set(shell+":peer", "null")
	_, err = reader.GetAssetAdministrationShellByID(ctx, shell)
	require.NoError(t, err)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "stop_shell_cutover_commit"))
	require.ErrorContains(t, f.migrate(t, f.split()...), "fixture_stop_shell_cutover")
	state(common.EnforcementMigrating)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "resume_shell_cutover_commit"))
	set(shell, `[false]`)
	require.ErrorContains(t, f.migrate(t, f.split()...), "BASYXCFG-SHELLEXTENSIONS-INVALID 1 Shell extension payload(s)")
	state(common.EnforcementMigrating)
	set(shell, valid)
	require.NoError(t, f.migrate(t, f.split()...))
	state(common.EnforcementMigrated)
}
