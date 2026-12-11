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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const unqualifiedPolicy = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":{"$regex":[{"$strVal":"abc"},{"$strVal":"^a"}]}}]}}`

func TestOnlyDesignatedPublisherImportsItsStartupFile(t *testing.T) {
	f := newFixture(t)
	const scopeName = "joint"
	shared := scope{Name: scopeName, Logins: []string{f.alpha}, Controllers: []string{f.beta, f.reader},
		PolicyManagementControllers: []string{f.beta}, StartupPublisher: f.alpha}
	manifest := map[string]any{"scopes": []scope{shared}, "archivedPolicyScopes": []string{"alpha", "beta"}}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_management_controller"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_follower_policy_write"))
	require.ErrorContains(t, f.migrateManifest(t, manifest), "ENFORCEMENT-POLICY-FOLLOWER")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_follower_policy_write"))
	require.NoError(t, f.migrateManifest(t, manifest))
	publisherDB, followerDB := f.service(t, f.alpha, scopeName), f.service(t, f.beta, scopeName)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	trust := filepath.Join(dir, "trust.json")
	require.NoError(t, os.WriteFile(trust, []byte("[]"), 0600))
	const prefix = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":{"$boolean":`
	const suffix = `}}]}}`
	const allow, deny = prefix + "true" + suffix, prefix + "false" + suffix
	publisherFile, followerFile := filepath.Join(dir, "publisher.json"), filepath.Join(dir, "follower.json")
	require.NoError(t, os.WriteFile(publisherFile, []byte(allow), 0600))
	require.NoError(t, os.WriteFile(followerFile, []byte(deny), 0600))
	start := func(db *sql.DB, service, source string) (*abacpolicy.Repository, error) {
		cfg := &common.Config{PolicyEnforcementEnabled: true}
		cfg.ABAC.Enabled, cfg.ABAC.PolicyScope, cfg.ABAC.ModelPath = true, scopeName, source
		cfg.OIDC.TrustlistPath = trust
		r := chi.NewRouter()
		repo, setupErr := abacpolicy.SetupSecurityWithABACRepository(ctx, cfg, r, db, service)
		if setupErr == nil {
			r.Get("/description", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		}
		return repo, setupErr
	}
	_, err := start(followerDB, "digitaltwinregistryservice", followerFile)
	require.ErrorContains(t, err, "ABACPOLICY-ACTIVE-NOTFOUND")
	publisher := startCompetingPublisherReplicas(t, f, scopeName, func(source string) (*abacpolicy.Repository, error) {
		return start(publisherDB, "submodelrepositoryservice", source)
	}, publisherFile, followerFile)
	follower, err := start(followerDB, "digitaltwinregistryservice", followerFile)
	require.NoError(t, err)
	original := publisher.ActiveAccessModel().PolicyID()
	require.Equal(t, original, follower.ActiveAccessModel().PolicyID())
	require.Equal(t, 1, rowCount(t, followerDB, "abac_policy_versions"))
	_, err = follower.ImportStartupPolicy(ctx, []byte(deny), followerFile)
	require.ErrorContains(t, err, "ABACPOLICY-STARTUP-FOLLOWER")
	local, err := abacpolicy.NewRepository(followerDB, scopeName, chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = local.ImportStartupPolicy(ctx, []byte(deny), followerFile)
	require.ErrorContains(t, err, "ENFORCEMENT-STARTUP-PUBLISHER")
	manual := strings.Replace(allow, `"ROUTE":"*"`, `"ROUTE":"/description"`, 1)
	updated, err := follower.ImportPolicyAndActivate(ctx, []byte(manual), "authorized-management-api")
	require.NoError(t, err)
	require.NotEqual(t, original, updated.PolicyID)
	require.NoError(t, os.WriteFile(followerFile, []byte(allow), 0600))
	restarted, err := start(followerDB, "digitaltwinregistryservice", followerFile)
	require.NoError(t, err)
	require.Equal(t, updated.PolicyID, restarted.ActiveAccessModel().PolicyID())
	require.Equal(t, 2, rowCount(t, followerDB, "abac_policy_versions"))
	readonlyDB := f.service(t, f.reader, scopeName)
	readonly, err := start(readonlyDB, "digitaltwinregistryservice", followerFile)
	require.NoError(t, err)
	require.Equal(t, updated.PolicyID, readonly.ActiveAccessModel().PolicyID())
	checkActiveFollowerVisibility(t, follower, readonly, followerDB, readonlyDB, deny, updated.VersionID)
	_, err = readonly.ImportPolicy(ctx, []byte(allow), "readonly-credential")
	require.ErrorContains(t, err, "permission denied")
	cfg := &common.Config{PolicyEnforcementEnabled: true}
	cfg.ABAC.Enabled, cfg.ABAC.PolicyScope, cfg.ABAC.ManagementAPI.Enabled = true, scopeName, true
	_, err = abacpolicy.SetupSecurityWithABACRepository(ctx, cfg, chi.NewRouter(), readonlyDB, "digitaltwinregistryservice")
	require.ErrorContains(t, err, "ABACPOLICY-STARTUP-MANAGEMENTROLE")
	checkFollowerGrantDrift(t, f, readonlyDB, scopeName)
	require.Eventually(t, func() bool {
		active := publisher.ActiveAccessModel()
		return active != nil && active.PolicyID() == updated.PolicyID
	}, 3*time.Second, 20*time.Millisecond)
	checkIsolatedStartupPublisher(t, f, publisher, publisherFile, scopeName, updated.PolicyID)
	current, err := publisher.GetActivePolicyVersion(ctx)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		active := readonly.ActiveAccessModel()
		return active != nil && active.PolicyID() == current.PolicyID
	}, 3*time.Second, 20*time.Millisecond)
}

func checkActiveFollowerVisibility(t *testing.T, manager, follower *abacpolicy.Repository, managerDB, followerDB *sql.DB, draftJSON string, activeID int64) {
	t.Helper()
	draft, err := manager.ImportPolicy(t.Context(), []byte(draftJSON), "staged-follower-visibility")
	require.NoError(t, err)
	versions, err := manager.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	require.Len(t, versions, 3)
	visible, err := follower.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	require.Len(t, visible, 1)
	require.Equal(t, activeID, visible[0].VersionID)
	for _, version := range versions {
		rules, loadErr := manager.ListRules(t.Context(), version.VersionID)
		require.NoError(t, loadErr)
		require.NotEmpty(t, rules)
		seen, loadErr := follower.ListRules(t.Context(), version.VersionID)
		require.NoError(t, loadErr)
		if version.VersionID == activeID {
			require.Equal(t, rules, seen)
		} else {
			require.Empty(t, seen)
		}
	}
	require.NotEqual(t, activeID, draft.VersionID)
	require.Positive(t, rowCount(t, managerDB, "abac_policy_events"))
	require.Zero(t, rowCount(t, followerDB, "abac_policy_events"))
}

func checkIsolatedStartupPublisher(t *testing.T, f *scopeFixture, pub *abacpolicy.Repository, file, scope, previous string) {
	t.Helper()
	cfg := &common.Config{PolicyEnforcementEnabled: true}
	cfg.ABAC.Enabled, cfg.ABAC.PolicyScope, cfg.ABAC.ModelPath = true, scope, file
	dsn := f.url
	dsn.User = url.UserPassword(f.reader, "scope-integration")
	cfg.Postgres.DSN = dsn.String()
	require.ErrorContains(t, abacpolicy.PublishStartupPolicy(t.Context(), cfg, "digitaltwinregistryservice"), "PUBLISHER-LOGIN")
	dsn.User = url.UserPassword(f.alpha, "scope-integration")
	cfg.Postgres.DSN = dsn.String()
	require.NoError(t, abacpolicy.PublishStartupPolicy(t.Context(), cfg, "submodelrepositoryservice"))
	active, err := pub.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, previous, active.PolicyID)
	require.NoError(t, abacpolicy.PublishStartupPolicy(t.Context(), cfg, "digitaltwinregistryservice"))
	active, err = pub.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	require.NotEqual(t, previous, active.PolicyID)
}

func checkFollowerGrantDrift(t *testing.T, f *scopeFixture, db *sql.DB, scope string) {
	t.Helper()
	conn, err := db.Conn(t.Context())
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_follower_policy_write"))
	q, args, err := dialect.Update("abac_policy_events").Set(goqu.Record{"operation": "unexpected"}).
		Where(goqu.V(false)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = conn.ExecContext(t.Context(), q, args...)
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FOLLOWER")
	q, args, err = dialect.Select(goqu.Func("basyx_enforcement.controller_safe", scope)).Prepared(true).ToSQL()
	require.NoError(t, err)
	var safe bool
	require.NoError(t, conn.QueryRowContext(t.Context(), q, args...).Scan(&safe))
	require.False(t, safe)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_follower_policy_write"))
	require.NoError(t, conn.QueryRowContext(t.Context(), q, args...).Scan(&safe))
	require.True(t, safe)
}

func startCompetingPublisherReplicas(t *testing.T, f *scopeFixture, scope string, start func(string) (*abacpolicy.Repository, error), files ...string) *abacpolicy.Repository {
	t.Helper()
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	key := goqu.Func("pg_catalog.hashtextextended", "basyx:abac:publication:"+scope, int64(0))
	q, args, err := dialect.Select(goqu.Func("pg_catalog.pg_advisory_xact_lock", key)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	type outcome struct {
		repo *abacpolicy.Repository
		err  error
	}
	done := make(chan outcome, len(files))
	for _, source := range files {
		go func() {
			repo, err := start(source)
			done <- outcome{repo, err}
		}()
	}
	currentDB := dialect.From(goqu.S("pg_catalog").Table("pg_database")).Select("oid").Where(goqu.C("datname").Eq(goqu.Func("current_database")))
	waiting := dialect.From(goqu.S("pg_catalog").Table("pg_locks")).Select(goqu.COUNT("*")).Where(goqu.Ex{
		"database": currentDB, "locktype": "advisory", "granted": false,
	})
	require.Eventually(t, func() bool {
		var count int
		return readRow(t, f.db, waiting, &count) == nil && count == len(files)
	}, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, tx.Commit())
	first := <-done
	require.NoError(t, first.err)
	for range len(files) - 1 {
		next := <-done
		require.NoError(t, next.err)
		require.Equal(t, first.repo.ActiveAccessModel().PolicyID(), next.repo.ActiveAccessModel().PolicyID())
	}
	return first.repo
}

func TestScopePublicationReachesRunningServices(t *testing.T) {
	f := newMigrationFixture(t, true)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	a := f.service(t, f.alpha, "alpha")
	reader := f.service(t, f.reader, "alpha")
	b := f.service(t, f.beta, "beta")
	publisher := func(db *sql.DB, scope string) *abacpolicy.Repository {
		router := chi.NewRouter()
		router.Get("/description", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		repo, err := abacpolicy.NewRepository(db, scope, router, "")
		require.NoError(t, err)
		return repo
	}
	publish := func(repo *abacpolicy.Repository, formula string) *abacpolicy.PolicyVersion {
		rule := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"*"}],"FORMULA":` + formula + `}]}}`)
		v, err := repo.ImportPolicyAndActivate(t.Context(), rule, "scope-it")
		require.NoError(t, err)
		return v
	}
	writer := publisher(a, "alpha")
	first := publish(writer, `{"$boolean":true}`)
	beta := publish(publisher(b, "beta"), `{"$boolean":true}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	path := filepath.Join(t.TempDir(), "trust.json")
	require.NoError(t, os.WriteFile(path, []byte("[]"), 0600))
	start := func(db *sql.DB, scope string) *abacpolicy.Repository {
		cfg := &common.Config{PolicyEnforcementEnabled: true}
		cfg.ABAC.Enabled, cfg.ABAC.PolicyScope, cfg.ABAC.PolicyFileImport = true, scope, common.ABACPolicyFileImportNever
		cfg.OIDC.TrustlistPath = path
		repo, err := abacpolicy.SetupSecurityWithABACRepository(ctx, cfg, chi.NewRouter(), db, "test")
		require.NoError(t, err)
		return repo
	}
	peer := start(reader, "alpha")
	other := start(b, "beta")
	require.Equal(t, first.PolicyID, peer.ActiveAccessModel().PolicyID())
	writer = start(a, "alpha")
	change := publish(writer, `{"$boolean":false}`)
	require.NotEqual(t, first.PolicyID, change.PolicyID)
	require.Eventually(t, func() bool {
		active := peer.ActiveAccessModel()
		return active != nil && active.PolicyID() == change.PolicyID
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, beta.PolicyID, other.ActiveAccessModel().PolicyID())
	draft, err := writer.ImportPolicy(t.Context(), []byte(unqualifiedPolicy), "scope-it")
	require.NoError(t, err)
	report, err := writer.ValidatePolicy(t.Context(), draft.VersionID)
	require.NoError(t, err)
	require.False(t, report.Valid)
	require.Contains(t, report.Error, "ENFORCEMENT-POLICY-FORMULA")
	_, err = writer.ActivatePolicy(t.Context(), draft.VersionID)
	require.True(t, common.IsErrBadRequest(err), "%v", err)
	require.Equal(t, change.PolicyID, writer.ActiveAccessModel().PolicyID())
	mixed := strings.Replace(createPolicy, `"RIGHTS":["CREATE"]`, `"RIGHTS":["READ","CREATE"]`, 1)
	mixed = strings.Replace(mixed, `{"$attribute":{"CLAIM":"sub"}},{"$strVal":"readers-only"}`, `{"$field":"$sme#value"},{"$strVal":"readers-only"}`, 1)
	draft, err = writer.ImportPolicy(t.Context(), []byte(mixed), "read-and-create")
	require.NoError(t, err)
	_, err = writer.ActivatePolicy(t.Context(), draft.VersionID)
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")

	q, args, err := dialect.Update("abac_policy_rules").Set(goqu.Record{"formula_json": `{"$boolean":true}`}).
		Where(goqu.C("version_id").Eq(change.VersionID)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = a.ExecContext(t.Context(), q, args...)
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-IMMUTABLE")
}
