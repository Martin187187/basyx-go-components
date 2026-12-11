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
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func TestPopulatedReleaseUpgradePreservesBusinessValuesAndGrants(t *testing.T) {
	t.Parallel()
	var before string
	var patchStarted time.Time
	var objectKey string
	row := goqu.Func("jsonb_build_array", goqu.C("id"), goqu.C("value_text"), goqu.C("db_created_at"), goqu.C("db_updated_at"))
	checkData := dialect.From("property_element").Select(goqu.COUNT("*"), goqu.Func("md5", goqu.L("string_agg(?, '' ORDER BY ?)", goqu.Cast(row, "text"), goqu.C("id"))))
	f := newMigrationFixtureWithLegacyData(t, true, func(f *scopeFixture) {
		var current string
		require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("schema_version"), &current))
		require.Equal(t, "v1.2.3", current)
		require.NoError(t, f.executeFixture(t.Context(), f.db, "populated_release"))
		var count int
		require.NoError(t, readRow(t, f.db, checkData, &count, &before))
		require.Equal(t, 120001, count)
		var authID string
		require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq("urn:upgrade:wide")), &authID))
		objectKey = "submodel:" + authID
		require.True(t, insertGrant(t, f.db, grant(objectKey)))
		patchStarted = time.Now()
	})
	t.Logf("Patched populated v1.2.3 database and initialized compatibility fixtures in %v", time.Since(patchStarted))
	var state string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &state))
	require.Equal(t, common.EnforcementLegacy, state)
	ownerColumns := dialect.From(goqu.S("information_schema").Table("columns")).Select(goqu.COUNT("*")).Where(goqu.Ex{
		"table_schema": "public", "column_name": "policy_submodel_id",
		"table_name": []string{"property_element", "multilanguage_property_value", "submodel_element_semantic_id_reference_key"},
	})
	lookupIndexes := dialect.From(goqu.S("pg_catalog").Table("pg_indexes")).Select(goqu.COUNT("*")).Where(goqu.Ex{
		"schemaname": "public", "indexname": []string{"ix_sme_sub_path_c", "ix_sme_sub_idshort", "ix_policy_descriptor_endpoint_owner_href", "ix_policy_descriptor_semantic_key"},
	})
	recorderIndexes := dialect.From(goqu.S("pg_catalog").Table("pg_indexes")).Select(goqu.COUNT("*")).Where(goqu.Ex{
		"schemaname": "public", "indexname": []string{"recorder_history_artifact_intent", "recorder_mutation_artifact_intent"},
	})
	var columns, indexes, auditIndexes int
	require.NoError(t, readRow(t, f.db, recorderIndexes, &auditIndexes))
	require.Zero(t, auditIndexes)
	require.NoError(t, readRow(t, f.db, ownerColumns, &columns))
	require.NoError(t, readRow(t, f.db, lookupIndexes, &indexes))
	require.Zero(t, columns)
	require.Zero(t, indexes)
	f.installSigningKey(t, f.protected)
	started := time.Now()
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": []scope{{Name: "alpha", Logins: []string{f.alpha}, ProtectedReaders: []string{f.protected}}}, "archivedPolicyScopes": []string{"beta"}}))
	t.Logf("Converted scoped state and built opt-in value indexes in %v for 120001 Properties", time.Since(started))
	var count int
	var after string
	require.NoError(t, readRow(t, f.db, checkData, &count, &after))
	require.Equal(t, 120001, count)
	require.Equal(t, before, after)
	require.NoError(t, readRow(t, f.db, ownerColumns, &columns))
	require.NoError(t, readRow(t, f.db, lookupIndexes, &indexes))
	require.Equal(t, 3, columns)
	require.Equal(t, 4, indexes)
	require.NoError(t, readRow(t, f.db, recorderIndexes, &auditIndexes))
	require.Zero(t, auditIndexes)
	require.NoError(t, readRow(t, f.service(t, f.alpha, "alpha"), dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.C("object_key").Eq(objectKey)), &count))
	require.Equal(t, 1, count)
}

func TestCutoverRejectsVersionMarkerWithoutReleasePatch(t *testing.T) {
	f := newEmptyScopeFixture(t, true)
	f.install(t, func(f *scopeFixture) {
		query, args, err := dialect.Update("basyxsystem").Set(goqu.Record{"schema_version": common.CURRENT_DATABASE_VERSION}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	})
	require.ErrorContains(t, f.migrate(t, f.split()...), "BASYXCFG-ENFORCEMENT-SCHEMASHAPE")
	var version string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("schema_version"), &version))
	require.Equal(t, common.CURRENT_DATABASE_VERSION, version)
}
