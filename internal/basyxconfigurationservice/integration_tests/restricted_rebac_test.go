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
	"os"
	"path/filepath"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func TestRestrictedControlReconcilesOnlyItsScopeAndRequiresAudit(t *testing.T) {
	f := newMigrationFixture(t, true)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "limited_control"))
	orphan := grant("aas_descriptor:00000000-0000-4000-8000-000000000099")
	require.True(t, insertGrant(t, f.db, orphan))
	scopes := f.split()
	for i := range scopes {
		scopes[i].Objects = append(scopes[i].Objects, orphan.ObjectKey)
	}
	require.NoError(t, f.migrate(t, scopes...))
	a, b := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.ErrorContains(t, readRow(t, a, dialect.From("submodel").Select("auth_uuid"), new(string)), "permission denied")
	require.ErrorContains(t, readRow(t, a, dialect.From("aas").Select("aas_id"), new(string)), "permission denied")
	require.Len(t, mustGrants(t, a, orphan.ObjectKey), 1)
	require.Len(t, mustGrants(t, b, orphan.ObjectKey), 1)
	assertNewDescriptorOrphanRejected(t, a)
	tx, err := a.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.reconcile_relationships")).Select("grants", "links", "derivations", "invitations").ToSQL()
	require.NoError(t, err)
	var report rebac.ReconcileReport
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&report.OrphanGrants, &report.OrphanLinks, &report.OrphanDerivations, &report.OrphanInvitations))
	require.Equal(t, rebac.ReconcileReport{OrphanGrants: 1, OrphanLinks: 1, OrphanDerivations: 1}, report)
	require.ErrorContains(t, tx.Commit(), "ENFORCEMENT-RECONCILE-AUDIT")
	require.Equal(t, 2, rowCount(t, a, "rebac_grant"))
	cfg := &common.Config{PolicyEnforcementEnabled: true}
	cfg.OIDC.TrustlistPath = filepath.Join(t.TempDir(), "oidc.json")
	require.NoError(t, os.WriteFile(cfg.OIDC.TrustlistPath, []byte("[]"), 0600))
	cfg.ABAC.Enabled, cfg.ReBAC.Enabled = true, true
	rt, err := rebac.Setup(t.Context(), cfg, a)
	require.NoError(t, err)
	require.True(t, rt.Coordinator.Ready())
	require.Equal(t, 1, rowCount(t, a, "rebac_grant"))
	require.Equal(t, 1, rowCount(t, b, "rebac_grant"))
	require.Empty(t, mustGrants(t, a, orphan.ObjectKey))
	require.Len(t, mustGrants(t, b, orphan.ObjectKey), 1)
	var details string
	require.NoError(t, readRow(t, a, dialect.From("rebac_audit_event").Select("details").Order(goqu.C("id").Desc()).Limit(1), &details))
	require.JSONEq(t, `{"orphanGrants":1,"orphanLinks":1,"orphanInvitations":0,"orphanDerivations":1}`, details)
	check, err := rebac.VerifyAuditTrail(t.Context(), a, nil, "")
	require.NoError(t, err)
	require.True(t, check.Valid)
	require.NotEmpty(t, check.HeadHash)
}

func assertNewDescriptorOrphanRejected(t *testing.T, db *sql.DB) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = rebac.InsertGrant(t.Context(), tx, grant("submodel_descriptor:00000000-0000-4000-8000-000000000098"))
	require.ErrorContains(t, err, "owning_descriptor_fk")
}

func TestSignedReBACPointAdmissionRequiresCallerTargetAndScope(t *testing.T) {
	f := newMigrationFixture(t, true)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "limited_control"))
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	a, b, r := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta"), f.service(t, f.protected, "alpha")
	const id = "urn:scope:property"
	var sm string
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(id)), &sm))
	g := grant(rebac.ResourceKey("submodel", sm))
	g.Relation, g.SubjectKey = "viewer", "alpha-viewer"
	require.True(t, insertGrant(t, a, g))
	g.SubjectKey = "beta-viewer"
	require.True(t, insertGrant(t, b, g))
	probe := dialect.Select(goqu.Func("basyx_enforcement.rebac_point_read"))
	require.ErrorContains(t, readRow(t, a, probe, new(bool)), "permission denied")
	require.ErrorContains(t, readRow(t, r, dialect.From(goqu.Func("basyx_enforcement.reconcile_relationships")).Select("grants"), new(int)), "permission denied")
	require.ErrorContains(t, readRow(t, r, dialect.From("submodel").Select("auth_uuid"), new(string)), "permission denied")
	path := "/submodels/" + common.EncodeString(id) + "/submodel-elements/Pressure"
	run := func(subject, scope, method, target string) bool {
		t.Helper()
		tx, err := r.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": scope, "method": method, "path": target, "identifier": id, "elementPath": "Pressure", "claims": map[string]any{"sub": subject}, "subjectKeys": []string{subject}})
		q, args, err := probe.ToSQL()
		require.NoError(t, err)
		var allowed bool
		require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&allowed))
		return allowed
	}
	require.True(t, run("alpha-viewer", "alpha", "GET", path))
	require.False(t, run("beta-viewer", "alpha", "GET", path))
	require.False(t, run("alpha-viewer", "beta", "GET", path))
	require.False(t, run("ungranted", "alpha", "GET", path))
	require.False(t, run("alpha-viewer", "alpha", "POST", path))
	require.False(t, run("alpha-viewer", "alpha", "GET", path+"x"))
}
