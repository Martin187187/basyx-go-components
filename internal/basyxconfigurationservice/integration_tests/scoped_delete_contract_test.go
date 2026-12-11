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
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

const deleteContractID = "urn:test:deletion"

func checkRootDelete(t *testing.T, f *scopeFixture, client createContractClient, primary *sql.DB) {
	t.Helper()
	post := func(value string) (string, string) {
		res := client.post(t, "unrestricted", nil, bytes.NewReader(createBody(t, deleteContractID, value)))
		require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
		var uid string
		require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(deleteContractID)), &uid))
		return res.Header().Get("ETag"), uid
	}
	path := "/submodels/" + common.EncodeString(deleteContractID)
	remove := func(subject, tag string) int {
		return client.mutate(t, subject, nil, http.MethodDelete, path, nil, tag).Code
	}
	tag, uid := post("visible")
	require.NotEmpty(t, tag)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "scoped_delete_attachment"))
	restoreCheck := attachmentState(t, f)
	scopes := []*sql.DB{primary}
	if client.cfg.PolicyEnforcementEnabled {
		scopes = append(scopes, f.service(t, f.beta, "beta"))
	}
	protectedSnapshots := seedDeleteScopes(t, f, scopes, uid)
	if len(scopes) == 2 {
		insertDeleteGrant(t, scopes[1], grant(rebac.ResourceKey("submodel", uid)), client, "otherowner")
	}
	linked := grant(aasKey)
	insertDeleteGrant(t, primary, linked, client, "shellowner")
	el := grant(rebac.ResourceKey("submodel", uid))
	el.ObjectType, el.ObjectKey, el.ElementPath = "element", rebac.ElementKey(uid, "Reading"), "Reading"
	insertDeleteGrant(t, primary, el, client, "childowner")
	require.Equal(t, http.StatusForbidden, remove("shellowner", tag))
	require.Equal(t, http.StatusForbidden, remove("childowner", tag))
	snapshots := make([]map[string]int, len(scopes))
	for i, db := range scopes {
		snapshots[i] = deleteRelationCounts(t, db, uid)
		for table, count := range snapshots[i] {
			require.Positive(t, count, table)
		}
	}
	require.Equal(t, http.StatusForbidden, remove("otherowner", tag))
	require.Equal(t, http.StatusPreconditionRequired, remove("eraser", ""))
	require.Equal(t, http.StatusPreconditionFailed, remove("eraser", `"stale"`))
	restoreCheck(1)
	for i, db := range scopes {
		require.Equal(t, snapshots[i], deleteRelationCounts(t, db, uid))
	}
	res := client.mutate(t, "eraser", nil, http.MethodDelete, path, nil, tag)
	require.Equal(t, http.StatusNoContent, res.Code, res.Body.String())
	require.Empty(t, res.Body.Bytes())
	require.Empty(t, res.Header().Get("ETag"))
	restoreCheck(0)
	require.Zero(t, countCreatedRows(t, f.db, deleteContractID))
	require.Equal(t, http.StatusNotFound, remove("eraser", "*"))
	for i, db := range scopes {
		require.Empty(t, mustGrants(t, db, rebac.ResourceKey("submodel", uid)))
		require.Empty(t, mustGrants(t, db, rebac.ElementKey(uid, "Reading")))
		if client.cfg.PolicyEnforcementEnabled {
			for table, count := range deleteRelationCounts(t, db, uid) {
				require.Zero(t, count, table)
			}
		}
		chain, err := rebac.VerifyAuditTrail(t.Context(), db, nil, protectedSnapshots[i].HeadHash)
		require.NoError(t, err)
		require.Equal(t, protectedSnapshots[i], chain)
	}
	newTag, newUUID := post("blocked")
	require.NotEqual(t, uid, newUUID)
	require.NotEqual(t, tag, newTag)
	require.Equal(t, http.StatusForbidden, remove("eraser", newTag))
	require.Equal(t, http.StatusForbidden, remove("otherowner", newTag))
	require.Equal(t, http.StatusPreconditionFailed, remove("unrestricted", tag))
	require.Equal(t, http.StatusNoContent, remove("unrestricted", newTag))
}

func attachmentState(t *testing.T, f *scopeFixture) func(int) {
	t.Helper()
	var legacy, exclusive, shared int64
	require.NoError(t, readRow(t, f.db, dialect.From("file_data").Select("file_oid"), &legacy))
	content := func(name string) *goqu.SelectDataset {
		return dialect.From("binary_content").Where(goqu.C("sha256").Eq(fmt.Sprintf("%x", sha256.Sum256([]byte(name)))))
	}
	require.NoError(t, readRow(t, f.db, content("Exclusive").Select("file_oid"), &exclusive))
	require.NoError(t, readRow(t, f.db, content("Shared").Select("file_oid"), &shared))
	return func(remaining int) {
		t.Helper()
		for oid, count := range map[int64]int{legacy: remaining, exclusive: remaining, shared: 1} {
			var actual int
			require.NoError(t, readRow(t, f.db, dialect.From("pg_catalog.pg_largeobject_metadata").Select(goqu.COUNT("*")).Where(goqu.C("oid").Eq(oid)), &actual))
			require.Equal(t, count, actual)
		}
		var links int
		require.NoError(t, readRow(t, f.db, content("Shared").Select("reference_count"), &links))
		require.Equal(t, 1+remaining, links)
	}
}

func insertDeleteGrant(t *testing.T, db *sql.DB, g rebac.Grant, client createContractClient, subject string) {
	t.Helper()
	g.SubjectIssuer, g.SubjectName = client.issuer, "account-"+subject
	g.SubjectKey = rebac.UserKey(g.SubjectIssuer, g.SubjectName)
	require.True(t, insertGrant(t, db, g))
}

func deleteRelationCounts(t *testing.T, db *sql.DB, uid string) map[string]int {
	t.Helper()
	counts := make(map[string]int)
	keys := []string{rebac.ResourceKey("submodel", uid), rebac.ElementKey(uid, "Reading"), "element:" + uid + "." + strings.Repeat("c", 32)}
	for table, column := range map[string]string{"rebac_grant": "object_uuid", "rebac_invitation": "object_uuid", "rebac_submodel_link": "submodel_uuid", "rebac_derivation": "source_uuid", "rebac_object_revision": "object_key"} {
		predicate := goqu.C(column).Eq(uid)
		if column == "object_key" {
			predicate = goqu.C(column).In(keys)
		}
		var n int
		require.NoError(t, readRow(t, db, dialect.From(table).Select(goqu.COUNT("*")).Where(predicate), &n))
		counts[table] = n
	}
	return counts
}

func seedDeleteScopes(t *testing.T, f *scopeFixture, scopes []*sql.DB, uid string) []rebac.AuditVerification {
	t.Helper()
	var history []rebac.AuditVerification
	for _, db := range scopes {
		history = append(history, seedScopedDeleteAudit(t, f, db))
		require.NoError(t, f.executeFixture(t.Context(), db, "scoped_delete_relationships"))
		require.Len(t, mustGrants(t, db, rebac.ElementKey(uid, "Reading")), 1)
	}
	return history
}

func seedScopedDeleteAudit(t *testing.T, f *scopeFixture, db *sql.DB) rebac.AuditVerification {
	t.Helper()
	g := grant("repository:aasx_package")
	g.Relation, g.SubjectIssuer, g.SubjectName = rebac.RelationAdmin, "fixture", "audit-seed"
	g.SubjectKey = rebac.UserKey(g.SubjectIssuer, g.SubjectName)
	require.True(t, insertGrant(t, db, g))
	ns := scopedDeleteAuditSchema(t, db)
	recordDeleteFixtureAudit(t, f.db, ns, g.ObjectKey, rebac.AuditGrantsChanged, g.CreatedBy,
		fmt.Sprintf(`{"added":[{"relation":"admin","subject":%q}],"removed":[]}`, g.SubjectKey))
	head, err := rebac.VerifyAuditTrail(t.Context(), db, nil, "")
	require.NoError(t, err)
	require.True(t, head.Valid)
	require.Positive(t, head.Checked)
	return head
}

func scopedDeleteAuditSchema(t *testing.T, db *sql.DB) string {
	t.Helper()
	var ns string
	auditSchema := dialect.From(goqu.T("pg_class").Schema("pg_catalog").As("audit")).
		Join(goqu.T("pg_namespace").Schema("pg_catalog").As("ns"), goqu.On(goqu.I("ns.oid").Eq(goqu.I("audit.relnamespace")))).
		Select(goqu.I("ns.nspname")).Where(goqu.I("audit.oid").Eq(goqu.Func("to_regclass", "rebac_audit_event")))
	require.NoError(t, readRow(t, db, auditSchema, &ns))
	return ns
}

func TestScopedResourceDeleteSerializesNewRelationships(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.migrate(t, f.split()...))
	beta := f.service(t, f.beta, "beta")
	for _, family := range []string{"submodel", "concept_description", "aasx_package"} {
		for _, order := range []string{"delete commits", "delete rolls back", "grant commits first"} {
			t.Run(family+"/"+order, func(t *testing.T) {
				id := "urn:test:concurrent:" + order
				row := goqu.Record{"submodel_identifier": id}
				switch family {
				case "concept_description":
					row = goqu.Record{"id": id, "id_short": "Concurrent", "data": "{}"}
				case "aasx_package":
					row = goqu.Record{"package_id": id, "file_oid": goqu.Func("lo_from_bytea", 0, []byte("package")), "file_name": "package.aasx"}
				}
				statement, args, err := dialect.Insert(family).Rows(row).Returning("auth_uuid").Prepared(true).ToSQL()
				require.NoError(t, err)
				var uid string
				require.NoError(t, f.db.QueryRowContext(t.Context(), statement, args...).Scan(&uid))
				verifyDeleteOrdering(t, f, beta, family, uid, order)
			})
		}
	}
}

func verifyDeleteOrdering(t *testing.T, f *scopeFixture, beta *sql.DB, family, uid, order string) {
	t.Helper()
	del, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = del.Rollback() }()
	relationship, err := beta.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = relationship.Rollback() }()
	removeSQL, params, err := dialect.Delete(family).Where(goqu.C("auth_uuid").Eq(uid)).Prepared(true).ToSQL()
	require.NoError(t, err)
	g := grant(rebac.ResourceKey(family, uid))
	remove := func() error { _, e := del.ExecContext(t.Context(), removeSQL, params...); return e }
	add := func() error { _, e := rebac.InsertGrant(t.Context(), relationship, g); return e }
	first, second, blocking, waiting := remove, add, del, relationship
	if order == "grant commits first" {
		first, second, blocking, waiting = add, remove, relationship, del
	}
	blocker, waiter := sessionPID(t, blocking), sessionPID(t, waiting)
	require.NoError(t, first())
	done := make(chan error, 1)
	go func() { done <- second() }()
	require.Eventually(t, func() bool {
		var blocked bool
		ds := dialect.Select(goqu.L("? = ANY(?)", blocker, goqu.Func("pg_catalog.pg_blocking_pids", waiter)))
		return readRow(t, f.db, ds, &blocked) == nil && blocked
	}, 10*time.Second, 10*time.Millisecond)
	if order == "delete rolls back" {
		require.NoError(t, blocking.Rollback())
	} else {
		require.NoError(t, blocking.Commit())
	}
	err = <-done
	if order == "delete commits" {
		var pgErr *pgconn.PgError
		require.True(t, errors.As(err, &pgErr), "%v", err)
		require.Equal(t, "23503", pgErr.Code)
		require.NoError(t, waiting.Rollback())
	} else {
		require.NoError(t, err)
		require.NoError(t, waiting.Commit())
	}
	var remaining int
	require.NoError(t, readRow(t, f.db, dialect.From(family).Select(goqu.COUNT("*")).Where(goqu.C("auth_uuid").Eq(uid)), &remaining))
	if order == "delete rolls back" {
		require.Len(t, mustGrants(t, beta, g.ObjectKey), 1)
		require.Equal(t, 1, remaining)
	} else {
		require.Empty(t, mustGrants(t, beta, g.ObjectKey))
		require.Zero(t, remaining)
	}
}

func sessionPID(t *testing.T, tx *sql.Tx) int {
	t.Helper()
	q, args, err := dialect.Select(goqu.Func("pg_catalog.pg_backend_pid")).ToSQL()
	require.NoError(t, err)
	var pid int
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&pid))
	return pid
}
