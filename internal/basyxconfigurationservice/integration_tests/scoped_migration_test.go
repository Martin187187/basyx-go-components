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
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/version"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/eclipse-basyx/basyx-go-components/internal/historyevidenceverifier"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

var adminDSN string
var dialect = goqu.Dialect("postgres")
var schemaTemplate struct {
	sync.Mutex
	name    string
	cleanup func()
}

//go:embed testdata/session.sql
var fixtureSQL string

const (
	aasUUID       = "00000000-0000-4000-8000-000000000001"
	aasKey        = "aas:" + aasUUID
	submodelKey   = "submodel:00000000-0000-4000-8000-000000000002"
	descriptorKey = "aas_descriptor:00000000-0000-4000-8000-000000000003"
	repoKey       = "repository:aas"
)

func TestMain(m *testing.M) {
	os.Exit(runEnforcementSuite(m))
}

func runEnforcementSuite(m *testing.M) int {
	defer func() {
		if schemaTemplate.cleanup != nil {
			schemaTemplate.cleanup()
		}
	}()
	var err error
	processBinaryDir, err = os.MkdirTemp("", "basyx-enforcement-test-binaries-")
	if err != nil {
		slog.Error("cannot create test executable directory", "error.code", "TEST-ENFORCEMENT-BINARYDIR", "error", err)
		return 1
	}
	defer func() {
		if err := os.RemoveAll(processBinaryDir); err != nil {
			slog.Error("cannot remove test executable directory", "error.code", "TEST-ENFORCEMENT-CLEANBINS", "error", err)
		}
	}()
	standbyAdminDSN = os.Getenv("BASYX_SCOPE_STANDBY_IT_DSN")
	recorderStorageURL = os.Getenv("BASYX_RECORDER_IT_S3_ENDPOINT")
	if adminDSN = os.Getenv("BASYX_SCOPE_MIGRATION_IT_DSN"); adminDSN != "" {
		return m.Run()
	}
	rt := testenv.NewComposeRuntimeOrExit("enforcement-scope-it", []testenv.PortBinding{{Name: "db", EnvVar: "SCOPE_MIGRATION_DB_PORT"}, {Name: "recorder-storage", EnvVar: "RECORDER_S3_PORT"}, {Name: "standby", EnvVar: "SCOPE_MIGRATION_STANDBY_PORT"}})
	adminDSN = rt.PostgresURL("db", "postgres")
	standbyAdminDSN = rt.PostgresURL("standby", "postgres")
	recorderStorageURL = rt.LocalURL("recorder-storage")
	return testenv.RunComposeTestMain(m, testenv.ComposeTestMainOptions{
		ComposeFile: "compose.yaml", ProjectName: rt.ProjectName, Env: rt.Env(), UpArgs: []string{"up", "-d", "--wait"},
	})
}

type scopeFixture struct {
	db                                  *sql.DB
	url                                 url.URL
	alpha, beta, reader, old, protected string
	fixtureSQL                          string
	head                                rebac.AuditVerification
	testReadKey                         []byte
	bindingKeysPath                     string
}

func (f *scopeFixture) executeFixture(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, key string) error {
	_, rest, ok := strings.Cut(f.fixtureSQL, "\n-- "+key+"\n")
	if !ok {
		return fmt.Errorf("TEST-SCOPE-FIXTURE missing %s", key)
	}
	statement, _, _ := strings.Cut(rest, "\n-- ")
	_, err := db.ExecContext(ctx, statement)
	return err
}

func newFixture(t *testing.T) *scopeFixture {
	t.Helper()
	return newMigrationFixture(t, false)
}

func newMigrationFixture(t *testing.T, databaseOwner bool) *scopeFixture {
	t.Helper()
	return newMigrationFixtureWithLegacyData(t, databaseOwner, nil)
}

func newMigrationFixtureWithLegacyData(t *testing.T, databaseOwner bool, beforeUpgrade func(*scopeFixture)) *scopeFixture {
	t.Helper()
	var template string
	if !databaseOwner && beforeUpgrade == nil {
		template = configuredSchemaTemplate(t)
	}
	f := newScopeFixture(t, databaseOwner, template)
	if template == "" {
		f.install(t, beforeUpgrade)
	}
	f.seedAudit(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "seed"))
	require.True(t, insertGrant(t, f.db, grant(aasKey)))
	return f
}

func newEmptyScopeFixture(t *testing.T, databaseOwner bool) *scopeFixture {
	t.Helper()
	return newScopeFixture(t, databaseOwner, "")
}

func configuredSchemaTemplate(t *testing.T) string {
	t.Helper()
	schemaTemplate.Lock()
	defer schemaTemplate.Unlock()
	if schemaTemplate.name != "" {
		return schemaTemplate.name
	}
	name := "scope_schema_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	parsed, err := url.Parse(adminDSN)
	require.NoError(t, err)
	planned := &scopeFixture{url: *parsed, fixtureSQL: strings.ReplaceAll(fixtureSQL, "TEST_DATABASE", pgx.Identifier{name}.Sanitize())}
	planned.url.Path = "/" + name
	admin, err := sql.Open("pgx", adminDSN)
	require.NoError(t, err)
	require.NoError(t, planned.executeFixture(t.Context(), admin, "create_database"))
	cleanupContext := context.WithoutCancel(t.Context())
	schemaTemplate.cleanup = func() {
		defer func() { _ = admin.Close() }()
		if os.Getenv("BASYX_SCOPE_MIGRATION_IT_DSN") == "" {
			return
		}
		ctx, cancel := context.WithTimeout(cleanupContext, 20*time.Second)
		defer cancel()
		if err := planned.executeFixture(ctx, admin, "drop_database"); err != nil {
			slog.ErrorContext(ctx, "cannot drop schema template", "error.code", "TEST-SCOPE-TEMPLATEDROP", "error", err)
		}
	}
	planned.db, err = sql.Open("pgx", planned.url.String())
	require.NoError(t, err)
	defer func() { require.NoError(t, planned.db.Close()) }()
	planned.install(t, nil)
	schemaTemplate.name = name
	return name
}

func newScopeFixture(t *testing.T, databaseOwner bool, schemaSource string) *scopeFixture {
	t.Helper()
	parsed, err := url.Parse(adminDSN)
	require.NoError(t, err)
	admin, err := sql.Open("pgx", adminDSN)
	require.NoError(t, err)
	key := "scope_it_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	f := &scopeFixture{url: *parsed, alpha: key + "_a", beta: key + "_b", reader: key + "_r", old: key + "_old", protected: key + "_p"}
	f.url.Path = "/" + key
	quoted := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	f.fixtureSQL = strings.NewReplacer("TEST_DATABASE", quoted(key), "TEST_TEMPLATE", quoted(schemaSource), "TEST_ALPHA", quoted(f.alpha), "TEST_BETA", quoted(f.beta), "TEST_READER", quoted(f.reader), "TEST_OLD", quoted(f.old), "TEST_PROTECTED", quoted(f.protected), "TEST_MIGRATOR", quoted(key+"_m")).Replace(fixtureSQL)
	require.NoError(t, f.executeFixture(t.Context(), admin, "create_logins"))
	t.Cleanup(func() {
		require.NoError(t, f.executeFixture(context.WithoutCancel(t.Context()), admin, "drop_logins"))
		require.NoError(t, admin.Close())
	})
	createDB := "create_database"
	if databaseOwner {
		createDB = "create_owned_database"
		f.url.User = url.UserPassword(key+"_m", "scope-integration")
	} else if schemaSource != "" {
		createDB = "create_database_from_schema_template"
	}
	require.NoError(t, f.executeFixture(t.Context(), admin, createDB))
	t.Cleanup(func() {
		require.NoError(t, f.executeFixture(context.WithoutCancel(t.Context()), admin, "drop_database"))
	})
	f.db, err = sql.Open("pgx", f.url.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.db.Close()) })
	return f
}

func patchVersion(path string) string {
	return "go" + strings.ReplaceAll(strings.TrimSuffix(filepath.Base(path), ".sql"), "_", ".")
}

func (f *scopeFixture) install(t *testing.T, beforeUpgrade func(*scopeFixture)) {
	t.Helper()
	root := "../../../database"
	setup := &sequences.ExecutionContext{DB: f.db, Context: t.Context(), Config: &common.Config{}}
	_, err := sequences.NewSystemTable(setup).Execute(0)
	require.NoError(t, err)
	_, err = sequences.NewSchemaUpload(setup, filepath.Join(root, "base.sql")).Execute(0)
	require.NoError(t, err)
	files, err := filepath.Glob(filepath.Join(root, "patches", "*.sql"))
	require.NoError(t, err)
	slices.SortFunc(files, func(a, b string) int { return version.Compare(patchVersion(a), patchVersion(b)) })
	for _, file := range files {
		if patchVersion(file) == "go1.2.4" && beforeUpgrade != nil {
			beforeUpgrade(f)
		}
		_, err = sequences.NewSchemaPatch(setup, file, "v"+strings.TrimPrefix(patchVersion(file), "go")).Execute(0)
		require.NoError(t, err)
	}
}

func (f *scopeFixture) seedAudit(t *testing.T) {
	t.Helper()
	orphan := grant("aas:00000000-0000-4000-8000-000000000099")
	require.True(t, insertGrant(t, f.db, orphan))
	c := rebac.NewCoordinator(f.db, common.ReBACConfig{}, nil)
	report, err := c.ReconcileOrphans(t.Context())
	require.NoError(t, err)
	require.Equal(t, 1, report.OrphanGrants)
	f.head, err = rebac.VerifyAuditTrail(t.Context(), f.db, nil, "")
	require.NoError(t, err)
	require.True(t, f.head.Valid)
	require.Equal(t, 1, f.head.Checked)
}

func grant(key string) rebac.Grant {
	kind, id, _ := strings.Cut(key, ":")
	g := rebac.Grant{ObjectKey: key, ObjectType: kind, Relation: "owner", SubjectType: "user", SubjectKey: "legacy", SubjectIssuer: "issuer", SubjectName: "owner", CreatedBy: "migration-test"}
	if kind != "repository" {
		g.ObjectUUID = id
	}
	return g
}

func insertGrant(t *testing.T, db *sql.DB, g rebac.Grant) bool {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	inserted, err := rebac.InsertGrant(t.Context(), tx, g)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	return inserted
}

type scope struct {
	DPPReaders                  []string `json:"dppReaders,omitempty"`
	DPPWriters                  []string `json:"dppWriters,omitempty"`
	PolicyAdmins                []string `json:"policyAdministrators,omitempty"`
	PolicyManagementControllers []string `json:"policyManagementControllers,omitempty"`
	StartupPublisher            string   `json:"startupPublisher,omitempty"`
	AdminPublishers             []string `json:"adminPublishers,omitempty"`
	Managers                    []string `json:"managers,omitempty"`
	Controllers                 []string `json:"controllers,omitempty"`
	CompanyLogins               []string `json:"companyLogins,omitempty"`
	RecorderInspectors          []string `json:"recorderInspectors,omitempty"`
	ReBACAdministrators         []string `json:"rebacAdministrators,omitempty"`
	Recorders                   []string `json:"recorders,omitempty"`
	DPPPolicyFile               string   `json:"dppPolicyFile,omitempty"`
	Name                        string   `json:"name"`
	Logins                      []string `json:"logins,omitempty"`
	ProtectedReaders            []string `json:"protectedReaders,omitempty"`
	ProtectedWriters            []string `json:"protectedWriters,omitempty"`
	Readers                     []string `json:"readers,omitempty"`
	Objects                     []string `json:"objects,omitempty"`
}

func (f *scopeFixture) migrate(t *testing.T, scopes ...scope) error {
	t.Helper()
	return f.migrateManifest(t, map[string]any{"scopes": scopes})
}

func (f *scopeFixture) migrateManifest(t *testing.T, manifest map[string]any) error {
	t.Helper()
	data, err := json.Marshal(manifest)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "scopes.json")
	require.NoError(t, os.WriteFile(path, data, 0600))
	cfg := &common.Config{PolicyEnforcementEnabled: true}
	_, err = sequences.NewEnforcementMigration(&sequences.ExecutionContext{DB: f.db, Config: cfg, Context: t.Context()}, path, f.bindingKeysPath).Execute(0)
	return err
}

func (f *scopeFixture) service(t *testing.T, login, name string) *sql.DB {
	t.Helper()
	u := f.url
	u.User = url.UserPassword(login, "scope-integration")
	cfg := &common.Config{PolicyEnforcementEnabled: true, Postgres: common.PostgresConfig{DSN: u.String()}}
	db, err := common.OpenPostgresWithSchemaValidation(t.Context(), cfg, name, common.CURRENT_DATABASE_VERSION)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func readRow(t *testing.T, db *sql.DB, ds *goqu.SelectDataset, result ...any) error {
	t.Helper()
	query, args, err := ds.Prepared(true).ToSQL()
	require.NoError(t, err)
	return db.QueryRowContext(t.Context(), query, args...).Scan(result...)
}

func rowCount(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	require.NoError(t, readRow(t, db, dialect.From(table).Select(goqu.COUNT("*")), &n))
	return n
}

func TestSingleScopePreservesEveryRowAndChain(t *testing.T) {
	f := newFixture(t)
	shared := scope{Name: "shared", Logins: []string{f.alpha, f.beta}, Readers: []string{f.reader}}
	require.ErrorContains(t, f.migrate(t, shared), "STARTUP-PUBLISHER")
	shared.StartupPublisher = f.reader
	require.ErrorContains(t, f.migrate(t, shared), "STARTUP-PUBLISHER")
	shared.StartupPublisher = f.alpha
	require.ErrorContains(t, f.migrate(t, shared), "MISSINGSCOPE")
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": []scope{shared}, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	require.Equal(t, 2, rowCount(t, f.db, "public.abac_policy_versions"))
	a, b := f.service(t, f.alpha, "shared"), f.service(t, f.beta, "shared")
	require.Zero(t, rowCount(t, a, "public.abac_policy_versions"))
	for _, table := range []string{"rebac_grant", "rebac_invitation", "rebac_submodel_link", "rebac_derivation", "rebac_object_revision", "rebac_audit_event", "aas"} {
		require.Equal(t, 1, rowCount(t, a, table), table)
	}
	require.False(t, insertGrant(t, a, grant(aasKey)))
	require.True(t, insertGrant(t, a, grant(repoKey)))
	seen, err := rebac.ListGrants(t.Context(), b, repoKey)
	require.NoError(t, err)
	require.Len(t, seen, 1)
	check, err := rebac.VerifyAuditTrail(t.Context(), b, nil, f.head.HeadHash)
	require.NoError(t, err)
	require.Equal(t, f.head, check)
}

func TestScopedAuditOrdersOneChainWithoutSerializingPeers(t *testing.T) {
	f := newFixture(t)
	scopes := f.split()
	for i, resource := range []string{"00000000-0000-4000-8000-000000000101", "00000000-0000-4000-8000-000000000102"} {
		key := rebac.ResourceKey(rebac.TypeAAS, resource)
		require.True(t, insertGrant(t, f.db, grant(key)))
		scopes[i].Objects = append(scopes[i].Objects, key)
	}
	require.NoError(t, f.migrate(t, scopes...))
	a, b := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	var ns string
	schema := dialect.From(goqu.S("basyx_enforcement").Table("relationship_scope")).Where(goqu.C("scope_name").Eq("alpha"))
	require.NoError(t, readRow(t, f.db, schema.Select("schema_name"), &ns))

	held, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = held.Rollback() }()
	ds := dialect.Select(goqu.Func("basyx_enforcement.stage_scoped_audit",
		goqu.Cast(goqu.V(ns), "name"), "rebac", "reconciled", "system", goqu.Cast(goqu.V(`{}`), "jsonb")))
	q, args, err := ds.Prepared(true).ToSQL()
	require.NoError(t, err)
	var staged []byte
	require.NoError(t, held.QueryRowContext(t.Context(), q, args...).Scan(&staged))

	peer, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	_, err = rebac.NewCoordinator(b, common.ReBACConfig{}, nil).ReconcileOrphans(peer)
	require.NoError(t, err, "independent audit chain waited for alpha")
	peerAudit, err := rebac.VerifyAuditTrail(t.Context(), b, nil, "")
	require.NoError(t, err)
	require.True(t, peerAudit.Valid)
	require.Equal(t, 1, peerAudit.Checked)

	blocked, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	owner := rebac.NewCoordinator(a, common.ReBACConfig{}, nil)
	_, err = owner.ReconcileOrphans(blocked)
	require.Error(t, err, "coordinator did not wait for the signed writer's scope lock")
	require.ErrorIs(t, blocked.Err(), context.DeadlineExceeded)
	require.Zero(t, rowCount(t, a, "rebac_audit_event"))
	require.NoError(t, held.Rollback())
	_, err = owner.ReconcileOrphans(t.Context())
	require.NoError(t, err)
	ownAudit, err := rebac.VerifyAuditTrail(t.Context(), a, nil, "")
	require.NoError(t, err)
	require.True(t, ownAudit.Valid)
	require.Equal(t, 1, ownAudit.Checked)
}

func TestSplitScopesRetainMappedStateAndContinueAudit(t *testing.T) {
	f := newFixture(t)
	alpha := scope{Name: "alpha", Logins: []string{f.alpha}, Readers: []string{f.reader}, Objects: []string{aasKey, submodelKey, descriptorKey}}
	beta := scope{Name: "beta", Logins: []string{f.beta}, Objects: []string{repoKey}}
	require.NoError(t, f.migrate(t, alpha, beta))
	a, b, r := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta"), f.service(t, f.reader, "alpha")
	for _, table := range []string{"rebac_grant", "rebac_invitation", "rebac_submodel_link", "rebac_derivation"} {
		require.Equal(t, 1, rowCount(t, a, table), table)
		require.Zero(t, rowCount(t, b, table), table)
	}
	var uses, maximum int
	require.NoError(t, readRow(t, r, dialect.From("rebac_invitation").Select("used_count", "max_uses"), &uses, &maximum))
	require.Equal(t, 2, uses)
	require.Equal(t, 4, maximum)
	rev, err := rebac.ObjectRevision(t.Context(), b, repoKey)
	require.NoError(t, err)
	require.EqualValues(t, 9, rev)
	require.Zero(t, rowCount(t, a, "rebac_object_revision"))
	require.Equal(t, 1, rowCount(t, b, "aas"))
	require.True(t, insertGrant(t, b, grant(repoKey)))
	require.Zero(t, len(mustGrants(t, r, repoKey)))
	f.assertBoundaries(t, a, b, r)
	f.assertSplitAudit(t, a, b)
}

func mustGrants(t *testing.T, db *sql.DB, key string) []rebac.Grant {
	t.Helper()
	grants, err := rebac.ListGrants(t.Context(), db, key)
	require.NoError(t, err)
	return grants
}

func (f *scopeFixture) assertBoundaries(t *testing.T, a, b, r *sql.DB) {
	t.Helper()
	var ns string
	require.NoError(t, readRow(t, b, dialect.Select(goqu.Func("basyx_enforcement.scope_schema", "beta")), &ns))
	var inaccessible sql.NullString
	require.NoError(t, readRow(t, a, dialect.Select(goqu.Func("basyx_enforcement.scope_schema", "beta")), &inaccessible))
	require.False(t, inaccessible.Valid)
	for _, table := range []string{ns + ".rebac_grant", "basyx_rebac_archive.rebac_audit_event", "basyx_enforcement.relationship_login", "public.rebac_grant"} {
		var n int
		require.Error(t, readRow(t, a, dialect.From(table).Select(goqu.COUNT("*")), &n), table)
	}
	for _, c := range []struct {
		db    *sql.DB
		table string
	}{
		{r, "rebac_grant"}, {a, "rebac_audit_event"}, {f.db, "basyx_rebac_archive.rebac_audit_event"},
	} {
		q, args, err := dialect.Delete(c.table).ToSQL()
		require.NoError(t, err)
		_, err = c.db.ExecContext(t.Context(), q, args...)
		require.Error(t, err, c.table)
	}
}

func (f *scopeFixture) assertSplitAudit(t *testing.T, a, b *sql.DB) {
	t.Helper()
	require.Zero(t, rowCount(t, a, "rebac_audit_event"))
	require.Equal(t, 1, rowCount(t, f.db, "basyx_rebac_archive.rebac_audit_event"))
	origin, err := rebac.VerifyAuditTrail(t.Context(), b, nil, f.head.HeadHash)
	require.NoError(t, err)
	require.True(t, origin.Valid)
	require.Zero(t, origin.Checked)
	require.Equal(t, f.head.LastID, origin.LastID)
	require.Equal(t, f.head.HeadHash, origin.HeadHash)
	c := rebac.NewCoordinator(a, common.ReBACConfig{}, nil)
	_, err = c.ReconcileOrphans(t.Context())
	require.NoError(t, err)
	check, err := rebac.VerifyAuditRange(t.Context(), a, nil, rebac.AuditRange{AfterID: origin.LastID, AfterHash: origin.HeadHash})
	require.NoError(t, err)
	require.True(t, check.Valid)
	require.True(t, check.Complete)
	require.Equal(t, 1, check.Checked)
	require.Greater(t, check.LastID, origin.LastID)
	require.NotEqual(t, check.HeadHash, origin.HeadHash)
	untouched, err := rebac.VerifyAuditTrail(t.Context(), b, nil, origin.HeadHash)
	require.NoError(t, err)
	require.Equal(t, origin, untouched)
}

func TestPreflightRejectsAmbiguityBeforeCutover(t *testing.T) {
	f := newFixture(t)
	alpha := scope{Name: "alpha", Logins: []string{f.alpha}, Objects: []string{aasKey, descriptorKey, submodelKey}}
	beta := scope{Name: "beta", Logins: []string{f.beta}, Objects: []string{repoKey}}
	cases := []struct {
		name   string
		change func(*scope, *scope)
		code   string
	}{
		{"missing object", func(_, b *scope) { b.Objects = nil }, "UNMAPPED"},
		{"separated edge", func(a, b *scope) {
			a.Objects = []string{aasKey, descriptorKey}
			b.Objects = []string{repoKey, submodelKey}
		}, "EDGE"},
		{"live token duplicate", func(_, b *scope) { b.Objects = []string{repoKey, aasKey} }, "INVITATION"},
		{"same principal twice", func(a, b *scope) { b.Logins = a.Logins }, "DUPLICATE"},
		{"missing principal", func(_, b *scope) { b.Logins = []string{"missing_scope_integration_login"} }, "UNKNOWNLOGIN"},
		{"unstartable scope", func(_, b *scope) { b.Name = "two words" }, "MANIFEST-SCOPE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := alpha, beta
			tc.change(&a, &b)
			require.ErrorContains(t, f.migrate(t, a, b), tc.code)
		})
	}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_signing_column"))
	require.ErrorContains(t, f.migrate(t, alpha, beta), "PRIVATEACL")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_signing_column"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_unsafe_membership"))
	require.ErrorContains(t, f.migrate(t, alpha, beta), "UNSAFELOGIN")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_unsafe_membership"))
	var state string
	require.NoError(t, readRow(t, f.db, dialect.From("basyxsystem").Select("enforcement_state"), &state))
	require.Equal(t, "legacy", state)
	require.Equal(t, 1, rowCount(t, f.db, "public.rebac_grant"))
	require.NoError(t, f.migrate(t, alpha, beta))
}

func (f *scopeFixture) split() []scope {
	return []scope{{Name: "alpha", Logins: []string{f.alpha}, Readers: []string{f.reader}, Objects: []string{aasKey, submodelKey, descriptorKey}},
		{Name: "beta", Logins: []string{f.beta}, Objects: []string{repoKey}}}
}

func TestConcurrentCutoverAndPhysicalReconnect(t *testing.T) {
	f := newFixture(t)
	scopes := f.split()
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- f.migrate(t, scopes...) }()
	}
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	require.NoError(t, f.migrate(t, scopes...))
	require.ErrorContains(t, f.migrate(t, scope{Name: "different", Logins: []string{f.alpha}}), "DIGEST")
	_, err := sequences.NewEnforcementMigration(&sequences.ExecutionContext{DB: f.db, Config: &common.Config{}, Context: t.Context()}, "", "").Execute(0)
	require.ErrorContains(t, err, "ONEWAY")
	u := f.url
	u.User = url.UserPassword(f.alpha, "scope-integration")
	cfg := &common.Config{Postgres: common.PostgresConfig{DSN: u.String()}}
	_, err = common.OpenPostgresWithSchemaValidation(t.Context(), cfg, "alpha", common.CURRENT_DATABASE_VERSION)
	require.ErrorContains(t, err, "ENFORCEMENT-REQUIRED")
	cfg.PolicyEnforcementEnabled = true
	_, err = common.OpenPostgresWithSchemaValidation(t.Context(), cfg, "beta", common.CURRENT_DATABASE_VERSION)
	require.ErrorContains(t, err, "ENFORCEMENT-SCOPE")
	a := f.service(t, f.alpha, "alpha")
	a.SetMaxIdleConns(0)
	var first, second int
	require.NoError(t, readRow(t, a, dialect.Select(goqu.Func("pg_backend_pid")), &first))
	require.NoError(t, readRow(t, a, dialect.Select(goqu.Func("pg_backend_pid")), &second))
	require.NotEqual(t, first, second)
	require.Len(t, mustGrants(t, a, aasKey), 1)
}

func TestABACRowsObserveAuthenticatedScope(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.migrate(t, f.split()...))
	a, b, r := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta"), f.service(t, f.reader, "alpha")
	q := dialect.From("abac_policy_versions").Select("service_scope", "version_id")
	var aScope, bScope string
	var aID, bID int64
	require.NoError(t, readRow(t, a, q, &aScope, &aID))
	require.NoError(t, readRow(t, b, q, &bScope, &bID))
	require.Equal(t, "alpha", aScope)
	require.Equal(t, "beta", bScope)
	require.NotEqual(t, aID, bID)
	require.Equal(t, 1, rowCount(t, r, "abac_policy_versions"))
	add := func(db *sql.DB, scope string, versionID int64) error {
		t.Helper()
		q, args, err := dialect.Insert("abac_policy_events").Rows(goqu.Record{"version_id": versionID, "service_scope": scope, "operation": "test"}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), q, args...)
		return err
	}
	require.NoError(t, add(a, "alpha", aID))
	require.Error(t, add(a, "beta", bID))
	require.Error(t, add(a, "alpha", bID))
	require.Error(t, add(r, "alpha", aID))
	require.Equal(t, 1, rowCount(t, r, "abac_policy_events"))
	require.Zero(t, rowCount(t, b, "abac_policy_events"))
}

func TestRetiredLegacyLoginRequiresConnectionDrain(t *testing.T) {
	f := newFixture(t)
	u := f.url
	u.User = url.UserPassword(f.old, "scope-integration")
	legacy, err := sql.Open("pgx", u.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = legacy.Close() })
	old, err := legacy.Conn(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = old.Close() })
	q, args, err := dialect.From("public.aas").Select(goqu.COUNT("*"), goqu.Func("pg_backend_pid")).ToSQL()
	require.NoError(t, err)
	var n, pid int
	require.NoError(t, old.QueryRowContext(t.Context(), q, args...).Scan(&n, &pid))
	require.Equal(t, 1, n)
	manifest := map[string]any{"scopes": f.split(), "retiredLogins": []string{f.old}}
	require.ErrorContains(t, f.migrateManifest(t, manifest), "OLDLOGIN")
	require.NoError(t, old.QueryRowContext(t.Context(), q, args...).Scan(&n, &pid))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "disable_old_login"))
	require.ErrorContains(t, f.migrateManifest(t, manifest), "CUTOVER-DRAIN")
	require.NoError(t, old.QueryRowContext(t.Context(), q, args...).Scan(&n, &pid))
	reconnect, err := sql.Open("pgx", u.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = reconnect.Close() })
	require.ErrorContains(t, reconnect.PingContext(t.Context()), "not permitted to log in")
	terminate := dialect.From("pg_stat_activity").Select(goqu.Func("pg_terminate_backend", goqu.C("pid"), 5000)).
		Where(goqu.Ex{"pid": pid, "usename": f.old, "datname": goqu.Func("current_database")})
	var terminated bool
	require.NoError(t, readRow(t, f.db, terminate, &terminated))
	require.True(t, terminated)
	require.Error(t, old.QueryRowContext(t.Context(), q, args...).Scan(&n, &pid))
	require.Error(t, reconnect.PingContext(t.Context()))
	require.NoError(t, f.migrateManifest(t, manifest))
	require.Equal(t, 1, rowCount(t, f.service(t, f.alpha, "alpha"), "public.aas"))
}

func TestArchiveVerifierReplaysOriginalChainWithExplicitReadAccess(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.migrate(t, f.split()...))
	_, err := rebac.VerifyArchivedAuditTrail(t.Context(), f.service(t, f.alpha, "alpha"), nil, f.head.HeadHash)
	require.Error(t, err)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "archive_verifier"))
	u := f.url
	u.User = url.UserPassword(f.old, "scope-integration")
	operator, err := sql.Open("pgx", u.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, operator.Close()) })
	check, err := rebac.VerifyArchivedAuditTrail(t.Context(), operator, nil, f.head.HeadHash)
	require.NoError(t, err)
	require.Equal(t, f.head, check)
	cfg := filepath.Join(t.TempDir(), "archive.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("postgres:\n  dsn: "+u.String()+"\n"), 0600))
	t.Setenv("RLS_PV_ENABLED", "false")
	var out, diagnostic bytes.Buffer
	code := historyevidenceverifier.Run(t.Context(), []string{"-config", cfg, "-rebac-audit-archive", "-expected-head-hash", f.head.HeadHash}, &out, &diagnostic)
	if _, configErr := common.LoadConfig(cfg); configErr != nil {
		require.ErrorContains(t, configErr, "CONFIG-ENFORCEMENT-UNQUALIFIED")
		require.Equal(t, 1, code)
		require.Contains(t, diagnostic.String(), "CONFIG-ENFORCEMENT-UNQUALIFIED")
		require.Empty(t, out.String())
		return
	}
	require.Equal(t, 0, code, diagnostic.String())
	var report rebac.AuditVerification
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Equal(t, f.head, report)
}
