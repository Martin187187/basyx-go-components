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
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

type managedDBRequest struct {
	scope, subject, method, path, etag string
	entries                            []rebac.ManagementGrant
	admins                             []string
}
type managedDBResult struct {
	Status   int
	ETag     string
	Event    *rebac.AuditEvent
	Document struct {
		Grants   []rebac.Grant
		Revision int64
	}
}

func scopedAdminOperation(t *testing.T, db *sql.DB, key []byte, req managedDBRequest, finish bool) (managedDBResult, error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, key, map[string]any{"scope": req.scope, "method": req.method, "path": req.path, "identifier": "urn:scope:property",
		"claims": map[string]any{"iss": "issuer", "sub": req.subject}, "subjectKeys": []string{rebac.UserKey("issuer", req.subject)},
		"management": rebac.ManagementIntent{AdminKeys: req.admins, IfMatch: req.etag, Entries: req.entries}})
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.manage_submodel")).ToSQL()
	require.NoError(t, err)
	var result managedDBResult
	var raw []byte
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&raw))
	require.NoError(t, json.Unmarshal(raw, &result))
	if result.Event != nil && finish {
		q, args, err = dialect.Select(goqu.Func("basyx_enforcement.complete_scoped_audit", goqu.Cast(goqu.V(nil), "jsonb"))).ToSQL()
		require.NoError(t, err)
		_, err = tx.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	return result, tx.Commit()
}

func TestScopedManagementPinsAdministratorsAndAuditsOwnerGrantRevoke(t *testing.T) {
	f := newMigrationFixture(t, true)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "limited_control"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "strict_control"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	scopes := f.split()
	scopes[0].Logins = nil
	scopes[0].Controllers = []string{f.alpha}
	scopes[0].Managers = []string{f.protected}
	scopes[0].AdminPublishers = []string{f.old}
	scopes[0].ReBACAdministrators = []string{"issuer|manager"}
	key := f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	manager, controller, audit := f.service(t, f.protected, "alpha"), f.service(t, f.alpha, "alpha"), f.service(t, f.reader, "alpha")
	for _, db := range []*sql.DB{manager, controller} {
		for _, table := range []string{"public.aas", "public.submodel", "public.async_job", "public.history_guard_config", "basyx_enforcement.manager_admins"} {
			require.ErrorContains(t, readRow(t, db, dialect.From(table).Select(goqu.COUNT("*")), new(int)), "permission denied")
		}
		var ns string
		require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("basyx_enforcement.scope_schema", "alpha")), &ns))
		require.ErrorContains(t, readRow(t, db, dialect.From(goqu.S(ns).Table("rebac_grant")).Select(goqu.COUNT("*")), new(int)), "permission denied")
	}
	keys := []string{rebac.UserKey("issuer", "manager")}
	route := "/submodels/" + common.EncodeString("urn:scope:property") + "/$access"
	q := managedDBRequest{"alpha", "manager", "GET", route, "", nil, keys}
	run := func(req managedDBRequest, want int) managedDBResult {
		t.Helper()
		r, err := scopedAdminOperation(t, manager, key, req, true)
		require.NoError(t, err)
		require.Equal(t, want, r.Status)
		return r
	}
	before := run(q, 200)
	denied := q
	denied.scope = "beta"
	run(denied, 404)
	denied = q
	denied.subject = "viewer"
	run(denied, 404)
	denied = q
	denied.admins = []string{rebac.UserKey("issuer", "another-admin")}
	run(denied, 503)
	owner := rebac.ManagementGrant{Relation: "owner", SubjectType: "user", Issuer: "issuer", Subject: "owner", Key: rebac.UserKey("issuer", "owner")}
	viewer := rebac.ManagementGrant{Relation: "viewer", SubjectType: "user", Issuer: "issuer", Subject: "viewer", Key: rebac.UserKey("issuer", "viewer")}
	recovery := q
	recovery.method = "PUT"
	recovery.path = "/security/rebac/admin/owners/submodel/" + common.EncodeString("urn:scope:property")
	recovery.entries = []rebac.ManagementGrant{owner}
	recovery.etag = before.ETag
	_, err := scopedAdminOperation(t, manager, key, recovery, false)
	require.ErrorContains(t, err, "ENFORCEMENT-MANAGEMENT-AUDIT")
	require.Empty(t, run(q, 200).Document.Grants)
	first := run(recovery, 200)
	require.EqualValues(t, 1, first.Document.Revision)
	put := q
	put.method = "PUT"
	put.path += "/grants"
	put.subject = "owner"
	put.entries = []rebac.ManagementGrant{owner, viewer}
	run(put, 428)
	put.etag = before.ETag
	run(put, 412)
	put.etag = first.ETag
	granted := run(put, 200)
	require.Len(t, granted.Document.Grants, 2)
	require.Equal(t, owner.Key, granted.Event.Actor)
	readAsViewer := q
	readAsViewer.subject = "viewer"
	run(readAsViewer, 404)
	put.etag = granted.ETag
	put.entries = []rebac.ManagementGrant{viewer}
	run(put, 409)
	put.entries = []rebac.ManagementGrant{owner}
	revoked := run(put, 200)
	require.EqualValues(t, 3, revoked.Document.Revision)
	check, err := rebac.VerifyAuditTrail(t.Context(), audit, nil, revoked.Event.Hash)
	require.NoError(t, err)
	require.True(t, check.Valid)
	require.Equal(t, 3, check.Checked)
	beta := f.service(t, f.beta, "beta")
	var uuid string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq("urn:scope:property")), &uuid))
	other := grant(rebac.ResourceKey("submodel", uuid))
	other.SubjectKey = viewer.Key
	require.True(t, insertGrant(t, beta, other))
	run(readAsViewer, 404)
	var group sync.WaitGroup
	statuses := make(chan int, 2)
	for _, subject := range []string{"peer-one", "peer-two"} {
		update := put
		candidate := viewer
		candidate.Subject, candidate.Key = subject, rebac.UserKey("issuer", subject)
		update.entries = []rebac.ManagementGrant{owner, candidate}
		update.etag = revoked.ETag
		group.Go(func() {
			out, err := scopedAdminOperation(t, manager, key, update, true)
			require.NoError(t, err)
			statuses <- out.Status
		})
	}
	group.Wait()
	close(statuses)
	var observed []int
	for status := range statuses {
		observed = append(observed, status)
	}
	require.ElementsMatch(t, []int{200, 412}, observed)

	expected := filepath.Join(t.TempDir(), "previous-admins.json")
	require.NoError(t, os.WriteFile(expected, []byte(`["issuer|manager"]`), 0600))
	publisherDSN := f.url
	publisherDSN.User = url.UserPassword(f.old, "scope-integration")
	cfg := &common.Config{PolicyEnforcementEnabled: true, Postgres: common.PostgresConfig{DSN: publisherDSN.String()}}
	cfg.ABAC.PolicyScope = "alpha"
	cfg.ReBAC.Administrators = []string{"issuer|replacement"}
	require.NoError(t, sequences.PublishReBACAdministrators(t.Context(), cfg, expected))
	require.ErrorContains(t, sequences.PublishReBACAdministrators(t.Context(), cfg, expected), "ADMINPUBLISHER-STALE")
	run(q, 503)
	q.admins = []string{rebac.UserKey("issuer", "replacement")}
	run(q, 404)
	q.subject = "replacement"
	run(q, 200)
	cfg.ABAC.PolicyScope = "beta"
	require.Error(t, sequences.PublishReBACAdministrators(t.Context(), cfg, expected))
	replayed, err := rebac.VerifyAuditTrail(t.Context(), audit, nil, "")
	require.NoError(t, err)
	require.True(t, replayed.Valid)
	require.Equal(t, 5, replayed.Checked)
}
