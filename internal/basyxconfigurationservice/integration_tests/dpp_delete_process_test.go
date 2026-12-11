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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

const deletePassportID = "urn:pilot:delete-passport"
const retainedShellID = "urn:pilot:retain-passport-reference"

func verifyPassportDeletion(t *testing.T, ref, guard sequenceEndpoint, joint, other *sql.DB, issuer string, token dppToken) {
	t.Helper()
	ids := passportMemberIdentity(t, guard.f, deletePassportID)
	seedPassportDeletionDescriptors(t, ref.f, passportMemberIdentity(t, ref.f, deletePassportID))
	derivations := seedPassportDeletionDescriptors(t, guard.f, ids)
	scopes := []*sql.DB{joint, other}
	heads := make([]rebac.AuditVerification, 0, len(scopes))
	for _, scope := range scopes {
		heads = append(heads, seedScopedDeleteAudit(t, guard.f, scope))
		ids.assign(t, scope, issuer, "retainedReader", "viewer", "shell", "metadata", "content")
		ids.approve(t, scope)
		require.NoError(t, guard.f.executeFixture(t.Context(), scope, "dpp_delete_scoped_state"))
		execDiscoveryDeleteFixture(t, scope, dialect.Insert("rebac_derivation").Rows(derivations))
	}
	ids.assign(t, other, issuer, "foreignEraser", "owner", "shell", "metadata", "content")
	endpoint := "/v1/dpps/" + deletePassportID
	foreign := testenv.DoHTTP(t, http.MethodDelete, guard.url+endpoint, nil, dppHeaders(token, "foreignEraser"))
	require.Equal(t, http.StatusForbidden, foreign.Status, string(foreign.Body))
	verifyLatePassportDeleteRollback(t, guard, endpoint, token, scopes, ids)
	for _, service := range []sequenceEndpoint{ref, guard} {
		verifyPassportDeleteWire(t, service, endpoint, token)
	}
	for i, scope := range scopes {
		assertPassportRelationshipState(t, scope, ids)
		var approvals int
		require.NoError(t, readRow(t, scope, dialect.From("rebac_submodel_link").Select(goqu.COUNT("*")).Where(goqu.C("submodel_uuid").Eq(ids.content)), &approvals))
		require.Equal(t, 1, approvals)
		after, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, "")
		require.NoError(t, err)
		require.Equal(t, heads[i], after)
	}
}

func seedPassportDeletionDescriptors(t *testing.T, fixture *scopeFixture, ids dppMemberIdentity) []goqu.Record {
	t.Helper()
	metadata := seedRootDescriptorDelete(t, fixture, deletePassportID+":metadata-descriptor", false)
	content := seedRootDescriptorDelete(t, fixture, deletePassportID+":content-descriptor", false)
	var metadataUUID, contentUUID string
	child := dialect.From("public.descriptor").Select("auth_uuid")
	require.NoError(t, readRow(t, fixture.db, child.Where(goqu.C("id").Eq(metadata.child)), &metadataUUID))
	require.NoError(t, readRow(t, fixture.db, child.Where(goqu.C("id").Eq(content.child)), &contentUUID))
	return []goqu.Record{
		{"object_uuid": metadata.root.uuid, "object_type": "aas_descriptor", "source_uuid": ids.shell, "source_type": "aas"},
		{"object_uuid": metadataUUID, "object_type": "submodel_descriptor", "source_uuid": ids.metadata, "source_type": "submodel"},
		{"object_uuid": contentUUID, "object_type": "submodel_descriptor", "source_uuid": ids.content, "source_type": "submodel"},
	}
}

func verifyPassportDeleteGrants(t *testing.T, ref, guard sequenceEndpoint, scoped *sql.DB, issuer, grouped string, token dppToken) {
	t.Helper()
	for _, endpoint := range []struct {
		service     sequenceEndpoint
		permissions *sql.DB
	}{{ref, ref.f.db}, {guard, scoped}} {
		id := deletePassportID + "-link"
		linked := passportMemberIdentity(t, endpoint.service.f, id)
		linked.assign(t, endpoint.permissions, issuer, "linkedOwner", "owner", "shell")
		linked.approve(t, endpoint.permissions)
		result := testenv.DoHTTP(t, http.MethodDelete, endpoint.service.url+"/v1/dpps/"+id, nil, dppHeaders(token, "linkedOwner"))
		require.Equal(t, http.StatusNotFound, result.Status, string(result.Body))
		require.Contains(t, string(result.Body), "DPP-DELDPP-GETSUBMODEL")
		id = deletePassportID + "-group"
		byGroup := passportMemberIdentity(t, endpoint.service.f, id)
		byGroup.assign(t, endpoint.permissions, issuer, "group:passport-producers", "owner", "shell", "metadata")
		result = testenv.DoHTTP(t, http.MethodDelete, endpoint.service.url+"/v1/dpps/"+id, nil, dppHeaders(token, grouped))
		require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
		id = deletePassportID + "-repo"
		admin := passportMemberIdentity(t, endpoint.service.f, id)
		admin.assign(t, endpoint.permissions, issuer, "deleteAdministrator", "admin", "repoAAS", "repoSM")
		result = testenv.DoHTTP(t, http.MethodDelete, endpoint.service.url+"/v1/dpps/"+id, nil, dppHeaders(token, "deleteAdministrator"))
		require.Equal(t, http.StatusNoContent, result.Status, string(result.Body))
	}
}

func verifyPassportDeleteRevocation(t *testing.T, guard sequenceEndpoint, scoped *sql.DB, issuer string, token dppToken) {
	t.Helper()
	const id = deletePassportID + "-link"
	const actor = "revokingOwner"
	url := guard.url + "/v1/dpps/" + id
	ids := passportMemberIdentity(t, guard.f, id)
	ids.assign(t, scoped, issuer, actor, "owner", "shell", "metadata")
	reader := dppHeaders(token, "reviewer")
	prior := testenv.DoHTTP(t, http.MethodGet, url, nil, reader)
	require.Equal(t, http.StatusOK, prior.Status)
	g := grant(rebac.ResourceKey("submodel", ids.metadata))
	g.SubjectKey = rebac.UserKey(issuer, actor)
	tx, err := scoped.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, g))
	result := make(chan testenv.HTTPResult, 1)
	headers := dppHeaders(token, actor)
	headers["If-Match"] = prior.Header.Get("ETag")
	go func() { result <- testenv.DoHTTP(t, http.MethodDelete, url, nil, headers) }()
	waitForDPPDatabaseBlock(t, guard.f, guard.f.old, result)
	require.NoError(t, tx.Commit())
	got := <-result
	require.Equal(t, http.StatusNotFound, got.Status, string(got.Body))
	require.Contains(t, string(got.Body), "DPP-DELDPP-GETSUBMODEL")
	require.Empty(t, got.Header.Get("ETag"))
	after := testenv.DoHTTP(t, http.MethodGet, url, nil, reader)
	require.Equal(t, prior.Body, after.Body)
	require.Equal(t, prior.Header.Get("ETag"), after.Header.Get("ETag"))
}

func verifyPassportDeleteWire(t *testing.T, service sequenceEndpoint, endpoint string, token dppToken) {
	t.Helper()
	url := service.url + endpoint
	observed := testenv.DoHTTP(t, http.MethodGet, url, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	tag := observed.Header.Get("ETag")
	require.NotEmpty(t, tag)
	headers := dppHeaders(token, "passportEraser")
	headers["If-Match"] = `"stale"`
	denied := testenv.DoHTTP(t, http.MethodDelete, url, nil, headers)
	require.Equal(t, http.StatusPreconditionFailed, denied.Status, string(denied.Body))
	unchanged := testenv.DoHTTP(t, http.MethodGet, url, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, observed.Body, unchanged.Body)
	require.Equal(t, tag, unchanged.Header.Get("ETag"))
	headers["If-Match"] = tag
	deleted := testenv.DoHTTP(t, http.MethodDelete, url, nil, headers)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	require.Empty(t, deleted.Body)
	require.Empty(t, deleted.Header.Get("ETag"))
	missing := testenv.DoHTTP(t, http.MethodDelete, url, nil, headers)
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	var values string
	query := dialect.From(goqu.T("submodel").As("s")).
		Join(goqu.T("submodel_element").As("e"), goqu.On(goqu.I("e.submodel_id").Eq(goqu.I("s.id")))).
		Join(goqu.T("property_element").As("p"), goqu.On(goqu.I("p.id").Eq(goqu.I("e.id")))).
		Select(goqu.I("p.value_text")).Where(goqu.I("e.id_short").Eq("Retained"),
		goqu.Func("starts_with", goqu.I("s.submodel_identifier"), deletePassportID+"/submodels/"))
	require.NoError(t, readRow(t, service.f.db, query, &values))
	require.Equal(t, "unchanged", values)
	var retained int
	links := dialect.From(goqu.T("aas").As("a")).
		Join(goqu.T("aas_submodel_reference").As("r"), goqu.On(goqu.I("r.aas_id").Eq(goqu.I("a.id")))).
		Join(goqu.T("aas_submodel_reference_key").As("k"), goqu.On(goqu.I("k.reference_id").Eq(goqu.I("r.id")))).
		Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("s.submodel_identifier").Eq(goqu.I("k.value")))).
		Select(goqu.COUNT("*")).Where(goqu.I("a.aas_id").Eq(retainedShellID))
	require.NoError(t, readRow(t, service.f.db, links, &retained))
	require.Equal(t, 1, retained)
}

func assertPassportRelationshipState(t *testing.T, scope *sql.DB, ids dppMemberIdentity) {
	t.Helper()
	for _, target := range []struct {
		kind, uid string
		retained  int
	}{
		{"aas", ids.shell, 0}, {"submodel", ids.metadata, 0}, {"submodel", ids.content, 1},
	} {
		for table, column := range map[string]string{"rebac_grant": "object_uuid", "rebac_invitation": "object_uuid", "rebac_derivation": "source_uuid", "rebac_object_revision": "object_key"} {
			var rows int
			identity := target.uid
			if column == "object_key" {
				identity = rebac.ResourceKey(target.kind, target.uid)
			}
			q := dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C(column).Eq(identity))
			require.NoError(t, readRow(t, scope, q, &rows))
			if target.retained == 0 {
				require.Zero(t, rows, table)
			} else {
				require.Positive(t, rows, table)
			}
		}
	}
	var links int
	require.NoError(t, readRow(t, scope, dialect.From("rebac_submodel_link").Select(goqu.COUNT("*")).Where(goqu.C("aas_uuid").Eq(ids.shell)), &links))
	require.Zero(t, links)
}

func verifyLatePassportDeleteRollback(t *testing.T, guard sequenceEndpoint, endpoint string, token dppToken, scopes []*sql.DB, ids dppMemberIdentity) {
	t.Helper()
	ctx := t.Context()
	url := guard.url + endpoint
	observed := testenv.DoHTTP(t, http.MethodGet, url, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, http.StatusOK, observed.Status)
	require.NoError(t, guard.f.executeFixture(ctx, guard.f.db, "dpp_delete_abort_metadata"))
	headers := dppHeaders(token, "passportEraser")
	headers["If-Match"] = observed.Header.Get("ETag")
	failed := testenv.DoHTTP(t, http.MethodDelete, url, nil, headers)
	require.Equal(t, http.StatusServiceUnavailable, failed.Status, string(failed.Body))
	require.NoError(t, guard.f.executeFixture(ctx, guard.f.db, "dpp_delete_restore_metadata"))
	after := testenv.DoHTTP(t, http.MethodGet, url, nil, dppHeaders(token, "reviewer"))
	require.Equal(t, observed.Body, after.Body)
	require.Equal(t, observed.Header.Get("ETag"), after.Header.Get("ETag"))
	for _, scope := range scopes {
		for _, k := range []string{"aas:" + ids.shell, "submodel:" + ids.metadata, "submodel:" + ids.content} {
			require.NotEmpty(t, mustGrants(t, scope, k))
		}
	}
}

func verifyDPPDeleteBinding(t *testing.T, db *sql.DB, revision int64, key []byte, issuer string) {
	t.Helper()
	digest := sha256.Sum256(nil)
	for _, change := range []struct {
		field string
		value any
	}{
		{"", nil}, {"method", "PATCH"}, {"scope", "other"}, {"path", "/v1/dpps/unbound"}, {"elementPath", "field"},
		{"mutationHash", "00"}, {"dppRevision", revision + 1}, {"dppRepresentation", "full"}, {"creator", map[string]string{"subject": "passportEraser"}},
	} {
		t.Run("delete_binding_"+change.field, func(t *testing.T) {
			tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			req := map[string]any{"method": "DELETE", "path": "/v1/dpps/" + elementDPPID, "identifier": elementDPPID, "scope": "joint",
				"elementPath": "", "dppRevision": revision, "dppRepresentation": "compressed", "mutationHash": hex.EncodeToString(digest[:]),
				"subjectKeys": []string{}, "claims": map[string]string{"sub": "passportEraser", "iss": issuer}}
			if change.field != "" {
				req[change.field] = change.value
			}
			bindReadTestEnvelope(t, tx, key, req)
			q, a, err := dialect.From(goqu.Func("basyx_enforcement.delete_dpp")).Select("accepted").Prepared(true).ToSQL()
			require.NoError(t, err)
			var accepted bool
			err = tx.QueryRowContext(t.Context(), q, a...).Scan(&accepted)
			if change.field == "" {
				require.NoError(t, err)
				require.True(t, accepted)
				return
			}
			var pg *pgconn.PgError
			require.ErrorAs(t, err, &pg)
			require.Contains(t, []string{"42501", "0A000"}, pg.Code)
		})
	}
}
