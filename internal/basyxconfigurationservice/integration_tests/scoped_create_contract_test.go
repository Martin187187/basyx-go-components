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
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type createContractClient struct {
	cfg     *common.Config
	handler http.Handler
	issuer  string
	sign    func(map[string]any) string
}

func (client createContractClient) post(t *testing.T, subject string, groups []string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	return client.mutate(t, subject, groups, http.MethodPost, "/submodels", body, "")
}

func (client createContractClient) mutate(t *testing.T, subject string, groups []string, method, path string, body io.Reader, match string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), client.cfg)
	req := httptest.NewRequestWithContext(ctx, method, path, body)
	if match != "" {
		req.Header.Set("If-Match", match)
	}
	req.Header.Set("Authorization", "Bearer "+client.sign(map[string]any{
		"iss": client.issuer, "sub": subject, "aud": "create-fixture", "exp": time.Now().Add(time.Hour).Unix(),
		"oid": "account-" + subject, "teams": groups,
	}))
	result := httptest.NewRecorder()
	client.handler.ServeHTTP(result, req)
	return result
}

func TestScopedSubmodelCreatorParity(t *testing.T) {
	for _, profile := range []struct {
		name    string
		guarded bool
	}{{"legacy", false}, {"guarded", true}} {
		t.Run(profile.name, func(t *testing.T) {
			f := newFixture(t)
			cfg := &common.Config{PolicyEnforcementEnabled: profile.guarded, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"},
				ReBAC: common.ReBACConfig{Enabled: true, SubjectClaim: "oid", GroupClaim: "teams"}}
			cfg.Server.ConditionalRequests.RequireIfMatch = true
			primary, peer := f.db, f.db
			backend, err := smpersistence.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
			require.NoError(t, err)
			if profile.guarded {
				key := f.installSigningKey(t, f.protected)
				scopes := f.split()
				scopes[0].ProtectedWriters = []string{f.protected}
				require.NoError(t, f.migrate(t, scopes...))
				primary = f.service(t, f.alpha, "alpha")
				peer = f.service(t, f.reader, "alpha")
				require.NoError(t, backend.SetProtectedWriter(normalProtectedWriter(t, f, cfg, key), cfg))
			}
			client := createContractClient{cfg: cfg}
			client.issuer, client.sign = testTokenIssuer(t)
			trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: client.issuer, Audience: "create-fixture"}})
			require.NoError(t, err)
			cfg.OIDC.TrustlistPath = privateFile(t, t.TempDir(), "trust.json", trust)
			oidc, _, err := auth.NewAudienceBoundOIDC(t.Context(), cfg)
			require.NoError(t, err)
			client.handler = oidc.Middleware(normalCreateRouter(t, cfg, primary, backend))
			checkScopedCreates(t, f, client, primary, peer)
			checkRootDelete(t, f, client, primary)
		})
	}
}

func createTeamGrant(issuer, team, relation string) rebac.Grant {
	return rebac.Grant{ObjectKey: "repository:submodel", ObjectType: "repository", Relation: relation,
		SubjectType: "group", SubjectKey: rebac.GroupKey(issuer, team), SubjectName: team, SubjectIssuer: issuer, CreatedBy: "fixture"}
}

func checkScopedCreates(t *testing.T, f *scopeFixture, client createContractClient, primary, peer *sql.DB) {
	t.Helper()
	const id = "urn:test:create:team"
	team := []string{"builders"}
	g := createTeamGrant(client.issuer, team[0], "creator")
	if client.cfg.PolicyEnforcementEnabled {
		other := f.service(t, f.beta, "beta")
		require.True(t, insertGrant(t, other, g))
		require.Equal(t, http.StatusForbidden, client.post(t, "member", team, bytes.NewReader(createBody(t, id, "blocked"))).Code)
	}
	require.True(t, insertGrant(t, primary, createTeamGrant("https://other.invalid", team[0], "creator")))
	require.Equal(t, http.StatusForbidden, client.post(t, "member", team, bytes.NewBufferString("{")).Code)
	require.True(t, insertGrant(t, primary, g))
	res := client.post(t, "member", team, bytes.NewReader(createBody(t, id, "blocked")))
	require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
	var created struct {
		Administration struct {
			Creator struct{ Keys []struct{ Value string } }
		}
	}
	require.NoError(t, json.Unmarshal(res.Body.Bytes(), &created))
	require.Len(t, created.Administration.Creator.Keys, 1)
	require.Equal(t, client.issuer+"|account-member", created.Administration.Creator.Keys[0].Value)
	key := assertScopedCreator(t, peer, id, client.issuer, "account-member")
	require.Equal(t, http.StatusConflict, client.post(t, "second", team, bytes.NewReader(createBody(t, id, "visible"))).Code)
	assertScopedCreator(t, peer, id, client.issuer, "account-member")
	if client.cfg.PolicyEnforcementEnabled {
		require.Empty(t, mustGrants(t, f.service(t, f.beta, "beta"), key))
	}
	checkRevokedCreate(t, f, client, primary, g)
	checkExplicitCreator(t, client, peer)
	require.True(t, insertGrant(t, primary, createTeamGrant(client.issuer, "operators", "admin")))
	res = client.post(t, "operator", []string{"operators"}, bytes.NewReader(createBody(t, "urn:test:create:admin", "blocked")))
	require.Equal(t, http.StatusCreated, res.Code, res.Body.String())
	assertScopedCreator(t, peer, "urn:test:create:admin", client.issuer, "account-operator")
}

func assertScopedCreator(t *testing.T, db *sql.DB, id, issuer, subject string) string {
	t.Helper()
	var uuid string
	require.NoError(t, readRow(t, db, dialect.From("submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(id)), &uuid))
	key := rebac.ResourceKey("submodel", uuid)
	grants := mustGrants(t, db, key)
	require.Len(t, grants, 1)
	owner := grants[0]
	require.Equal(t, "owner", owner.Relation)
	require.Equal(t, rebac.UserKey(issuer, subject), owner.SubjectKey)
	require.Equal(t, owner.SubjectKey, owner.CreatedBy)
	require.Equal(t, issuer, owner.SubjectIssuer)
	require.Equal(t, subject, owner.SubjectName)
	rev, err := rebac.ObjectRevision(t.Context(), db, key)
	require.NoError(t, err)
	require.EqualValues(t, 1, rev)
	return key
}

type onFirstRead struct {
	io.Reader
	before func()
}

func (r *onFirstRead) Read(p []byte) (int, error) {
	if r.before != nil {
		r.before()
		r.before = nil
	}
	return r.Reader.Read(p)
}

func checkRevokedCreate(t *testing.T, f *scopeFixture, client createContractClient, db *sql.DB, grant rebac.Grant) {
	t.Helper()
	remove := func() {
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, rebac.DeleteGrant(t.Context(), tx, grant))
		require.NoError(t, tx.Commit())
	}
	const id = "urn:test:create:revoked"
	team := []string{grant.SubjectName}
	if client.cfg.PolicyEnforcementEnabled {
		body := &onFirstRead{Reader: bytes.NewReader(createBody(t, id, "blocked")), before: remove}
		before := createdTableCounts(t, f.db)
		grants, revisions := rowCount(t, db, "rebac_grant"), rowCount(t, db, "rebac_object_revision")
		res := client.post(t, "member", team, body)
		require.Nil(t, body.before, "grant was revoked during request decoding")
		require.Equal(t, http.StatusForbidden, res.Code, res.Body.String())
		require.Equal(t, before, createdTableCounts(t, f.db))
		require.Equal(t, grants-1, rowCount(t, db, "rebac_grant"))
		require.Equal(t, revisions, rowCount(t, db, "rebac_object_revision"))
	} else {
		remove()
	}
	res := client.post(t, "member", team, bytes.NewBufferString("{"))
	require.Equal(t, http.StatusForbidden, res.Code, res.Body.String())
	require.Zero(t, countCreatedRows(t, f.db, id))
}

func checkExplicitCreator(t *testing.T, client createContractClient, peer *sql.DB) {
	t.Helper()
	const id = "urn:test:create:declared-creator"
	var body map[string]any
	require.NoError(t, json.Unmarshal(createBody(t, id, "visible"), &body))
	ref := map[string]any{"type": "ExternalReference", "keys": []any{map[string]string{"type": "GlobalReference", "value": "urn:test:declared"}}}
	body["administration"] = map[string]any{"creator": ref, "version": "1"}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	result := client.post(t, "creator", nil, bytes.NewReader(raw))
	require.Equal(t, http.StatusCreated, result.Code, result.Body.String())
	require.JSONEq(t, string(raw), result.Body.String())
	assertScopedCreator(t, peer, id, client.issuer, "account-creator")
	var admin []byte
	query := dialect.From("submodel_payload").Join(goqu.T("submodel"), goqu.On(goqu.I("submodel.id").Eq(goqu.I("submodel_payload.submodel_id")))).
		Select("administrative_information_payload").Where(goqu.I("submodel.submodel_identifier").Eq(id))
	require.NoError(t, readRow(t, peer, query, &admin))
	expected, err := json.Marshal(body["administration"])
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(admin))
}

func TestScopedCreatedOwnerAcrossServiceProcesses(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"restrict_policy_follower", "isolated_admin_publisher", "isolate_create_writer"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	keys := f.installReadKeys(t, f.protected, f.old, f.beta)
	scope := scope{Name: "joint", Logins: []string{f.alpha}, Controllers: []string{f.reader}, Managers: []string{f.old}, ProtectedReaders: []string{f.protected}, ProtectedWriters: []string{f.beta}, StartupPublisher: f.alpha}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": []any{scope}, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	primary := f.service(t, f.alpha, "joint")
	publisher, err := abacpolicy.NewRepository(primary, "joint", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(createPolicy), "creator-process")
	require.NoError(t, err)
	issuer, issue := recorderTestIdentity(t)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	env := []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=joint", "ABAC_POLICY_FILE_IMPORT=never", "REBAC_ENABLED=true",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + policyProcessDSN(f, f.reader),
		"RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected), "RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "read.key", []byte(keys[f.protected]))}
	reader := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	env = append(env, "RLS_PV_MANAGER_DSN="+policyProcessDSN(f, f.old), "RLS_PV_MANAGER_BINDING_KEY_FILE="+privateFile(t, dir, "manager.key", []byte(keys[f.old])),
		"RLS_PV_PROTECTED_WRITER_DSN="+policyProcessDSN(f, f.beta), "RLS_PV_WRITER_BINDING_KEY_FILE="+privateFile(t, dir, "write.key", []byte(keys[f.beta])))
	writer := environmentReadClient{base: startPolicyService(t, processBinary(t, filePublisherService), env), issue: issue}
	const id = "urn:test:create:process"
	body := createBody(t, id, "blocked")
	create := func() int { return writer.request(t, "member", http.MethodPost, "/submodels", body, "").Status }
	require.Equal(t, http.StatusForbidden, create())
	g := grant("repository:submodel")
	g.Relation, g.SubjectKey, g.SubjectIssuer, g.SubjectName = "creator", rebac.UserKey(issuer, "member"), issuer, "member"
	require.True(t, insertGrant(t, primary, g))
	res := writer.request(t, "member", http.MethodPost, "/submodels", body, "")
	require.Equal(t, http.StatusCreated, res.Status, string(res.Body))
	require.NotEmpty(t, res.Header.Get("ETag"))
	assertScopedCreator(t, primary, id, issuer, "member")
	path := "/submodels/" + common.EncodeString(id) + "/$reference"
	require.Equal(t, http.StatusOK, reader.request(t, "member", http.MethodGet, path, nil, "").Status)
	require.Equal(t, http.StatusForbidden, reader.request(t, "outsider", http.MethodGet, path, nil, "").Status)
	require.Equal(t, http.StatusConflict, create())
	envWriter := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	const envID = "urn:test:create:from-environment"
	newBody := createBody(t, envID, "blocked")
	denied := envWriter.request(t, "outsider", http.MethodPost, "/submodels", newBody, "")
	require.Equal(t, http.StatusForbidden, denied.Status)
	created := envWriter.request(t, "member", http.MethodPost, "/submodels", newBody, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.NotEmpty(t, created.Header.Get("ETag"))
	assertScopedCreator(t, primary, envID, issuer, "member")
	root := "/submodels/" + common.EncodeString(envID)
	access := writer.request(t, "member", http.MethodGet, root+"/$reference", nil, "")
	require.Equal(t, http.StatusOK, access.Status, string(access.Body))
	require.Equal(t, http.StatusForbidden, writer.request(t, "outsider", http.MethodGet, root+"/$reference", nil, "").Status)
	checkProcessOwnerDelete(t, envWriter, reader, id, res.Header.Get("ETag"))
	checkProcessOwnerDelete(t, writer, reader, envID, created.Header.Get("ETag"))
}

func checkProcessOwnerDelete(t *testing.T, writer, reader environmentReadClient, id, tag string) {
	t.Helper()
	path := "/submodels/" + common.EncodeString(id)
	require.Equal(t, http.StatusForbidden, writer.request(t, "outsider", http.MethodDelete, path, nil, "").Status)
	headers := map[string]string{"Authorization": "Bearer " + writer.issue("member", "environment-read", time.Now().Add(time.Hour)), "If-Match": `"old"`}
	res := testenv.DoHTTP(t, http.MethodDelete, writer.base+path, nil, headers)
	require.Equal(t, http.StatusPreconditionFailed, res.Status, string(res.Body))
	require.Equal(t, http.StatusOK, reader.request(t, "member", http.MethodGet, path+"/$reference", nil, "").Status)
	headers["If-Match"] = tag
	res = testenv.DoHTTP(t, http.MethodDelete, writer.base+path, nil, headers)
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("ETag"))
	require.Empty(t, res.Body)
}
