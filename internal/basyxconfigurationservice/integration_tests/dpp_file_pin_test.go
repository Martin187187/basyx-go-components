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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func TestDPPFilePinsActiveScopeWithoutManagementGrants(t *testing.T) {
	f := newMigrationFixture(t, true)
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.json")
	trust := filepath.Join(dir, "trust.json")
	allow := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":{"$boolean":true}}]}}`)
	deny := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":{"$boolean":false}}]}}`)
	require.NoError(t, os.WriteFile(file, allow, 0600))
	require.NoError(t, os.WriteFile(trust, []byte("[]"), 0600))
	scopes := f.split()
	scopes[0].DPPPolicyFile = file
	require.ErrorContains(t, f.migrate(t, scopes...), "DPP-CONFLICT")
	require.Equal(t, 2, rowCount(t, f.db, "public.abac_policy_versions"))

	// Start with two service logins using one preexisting authoritative revision.
	repo, err := abacpolicy.NewRepository(f.db, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	first, err := repo.ImportPolicyAndActivate(t.Context(), allow, "existing-publisher")
	require.NoError(t, err)
	scopes[0].Logins = append(scopes[0].Logins, f.protected)
	scopes[0].StartupPublisher = f.alpha
	// Matching metadata cannot hide a damaged materialized row in an old installation.
	setAccess := func(access string) {
		q, args, err := dialect.Update("abac_policy_rules").Set(goqu.Record{"access": access}).Where(goqu.C("version_id").Eq(first.VersionID)).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	setAccess("DISABLED")
	require.ErrorContains(t, f.migrate(t, scopes...), "DPP-CONFLICT")
	setAccess("ALLOW")
	require.NoError(t, f.migrate(t, scopes...))
	writer := f.service(t, f.alpha, "alpha")
	require.Equal(t, 2, rowCount(t, writer, "abac_policy_versions"))
	dburl := f.url
	dburl.User = url.UserPassword(f.protected, "scope-integration")
	dpp, err := sql.Open("pgx", dburl.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dpp.Close()) })
	var n int
	for _, table := range []string{"public.abac_policy_versions", "public.abac_policy_rules", "basyx_enforcement.dpp_file_source", "public.submodel"} {
		require.Error(t, readRow(t, dpp, dialect.From(table).Select(goqu.COUNT("*")), &n), table)
	}
	cfg := &common.Config{PolicyEnforcementEnabled: true}
	cfg.ABAC.Enabled = true
	cfg.ABAC.PolicyScope = "alpha"
	cfg.ABAC.ModelPath = file
	cfg.OIDC.TrustlistPath = trust
	setup := func(db *sql.DB) (*chi.Mux, error) {
		r := chi.NewRouter()
		err := abacpolicy.SetupPinnedDPPSecurity(t.Context(), cfg, r, db, auth.SecurityExtensions{})
		if err == nil {
			r.Get("/description", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		}
		return r, err
	}
	r, err := setup(dpp)
	require.NoError(t, err)
	check := func(r *chi.Mux, expected int) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/description", nil))
		require.Equal(t, expected, w.Code, w.Body.String())
	}
	check(r, http.StatusOK)
	_, err = setup(f.service(t, f.beta, "beta"))
	require.Error(t, err)
	require.NoError(t, os.WriteFile(file, deny, 0600))
	_, err = setup(dpp)
	require.ErrorContains(t, err, "DPP-PIN")
	cfg.ABAC.PolicyFileImport = common.ABACPolicyFileImportAlways
	_, err = abacpolicy.SetupSecurityWithABACRepository(t.Context(), cfg, chi.NewRouter(), writer, "other-service")
	require.ErrorContains(t, err, "STARTUP-DPPCONFLICT")
	check(r, http.StatusOK)
	publisher, err := abacpolicy.NewRepository(writer, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	changed, err := publisher.ImportPolicyAndActivate(t.Context(), deny, "authorized-publisher")
	require.NoError(t, err)
	require.NotEqual(t, first.VersionID, changed.VersionID)
	check(r, http.StatusServiceUnavailable)
	_, err = setup(dpp)
	require.NoError(t, err)
}

func TestDPPFilePreflightsGuardedPolicyBeforeConversion(t *testing.T) {
	f := newMigrationFixture(t, true)
	file := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(file, []byte(unqualifiedPolicy), 0600))
	scopes := append(f.split(), scope{Name: "dpp", ProtectedReaders: []string{f.protected}, DPPPolicyFile: file})
	f.installSigningKey(t, f.protected)
	require.ErrorContains(t, f.migrate(t, scopes...), "ENFORCEMENT-POLICY-FORMULA")
	var state string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &state))
	require.Equal(t, common.EnforcementLegacy, state)
	require.Zero(t, rowCount(t, f.db, "basyx_enforcement.dpp_file_source"))
	require.Equal(t, 2, rowCount(t, f.db, "public.abac_policy_versions"))
	allowed := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":{"$boolean":true}}]}}`)
	require.NoError(t, os.WriteFile(file, allowed, 0600))
	require.NoError(t, f.migrate(t, scopes...))
	var canChangeSource bool
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_table_privilege", f.protected, "basyx_enforcement.dpp_file_source", "UPDATE")), &canChangeSource))
	require.False(t, canChangeSource)
	db := f.service(t, f.protected, "dpp")
	var safe bool
	require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("basyx_enforcement.protected_reader_safe", "dpp")), &safe))
	require.True(t, safe)
}
