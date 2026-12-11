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
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

type pointActorFixture struct {
	context context.Context
	split   context.Context
	handler http.Handler
	scope   *scopeFixture
	grant   rebac.Grant
}

func pointActor(t *testing.T, standby *url.URL) pointActorFixture {
	t.Helper()
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, _, guarded := guardedReadFixtureAt(t, f, standby, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"other": ""}), "strict-point")
	require.NoError(t, err)
	signed, issuer := verifiedReadActor(t, guarded, "viewer")
	var resource string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier)), &resource))
	grant := rebac.Grant{ObjectKey: rebac.ResourceKey(rebac.TypeSubmodel, resource), ObjectType: rebac.TypeSubmodel, ObjectUUID: resource,
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "viewer"), SubjectIssuer: issuer, SubjectName: "viewer", CreatedBy: "point-test"}
	split := *cfg
	split.History.AuditIdentityMode = "extended"
	return pointActorFixture{common.ContextWithConfig(t.Context(), cfg), common.ContextWithConfig(t.Context(), &split), signed, f, grant}
}

func (f pointActorFixture) revoke(t *testing.T) {
	t.Helper()
	tx, err := f.scope.service(t, f.scope.alpha, "alpha").BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, f.grant))
	require.NoError(t, tx.Commit())
}

func (f pointActorFixture) compare(t *testing.T, id, path string, status int, headers ...http.Header) *httptest.ResponseRecorder {
	t.Helper()
	want := elementResponse(f.split, t, f.handler, "viewer", id, path, headers...)
	got := elementResponse(f.context, t, f.handler, "viewer", id, path, headers...)
	require.Equal(t, status, want.Code, want.Body.String())
	require.Equal(t, want.Code, got.Code, got.Body.String())
	require.Equal(t, want.Header(), got.Header())
	requireHTTPBodyParity(t, want, got)
	return got
}

func TestDeferredScopedRelationshipMatchesSplitHTTPAdmission(t *testing.T) {
	f := pointActor(t, nil)
	require.True(t, insertGrant(t, f.scope.service(t, f.scope.beta, "beta"), f.grant))
	for _, path := range []string{"C.Group.B", "C", "C.Missing", "C.Group.B?level=invalid", "C.Group.B/$metadata", "C.Group.B/$value"} {
		denied := f.compare(t, collectionIdentifier, path, http.StatusForbidden)
		require.Empty(t, denied.Header().Get("ETag"))
		require.NotContains(t, denied.Body.String(), "data-C.")
	}
	f.compare(t, "urn:missing", "C.Group.B", http.StatusForbidden)
	require.True(t, insertGrant(t, f.scope.service(t, f.scope.alpha, "alpha"), f.grant))
	for _, path := range []string{"C", "C.Group.B", "C.Group.B/$metadata", "C.Group.B/$value", "C?level=core"} {
		allowed := f.compare(t, collectionIdentifier, path, http.StatusOK)
		tag := allowed.Header().Get("ETag")
		require.NotEmpty(t, tag)
		f.compare(t, collectionIdentifier, path, http.StatusNotModified, http.Header{"If-None-Match": []string{tag}})
	}
	f.compare(t, collectionIdentifier, "C.Missing", http.StatusNotFound)
	f.compare(t, collectionIdentifier, "C?level=invalid", http.StatusBadRequest)
	require.NoError(t, f.scope.executeFixture(t.Context(), f.scope.db, "unsupported_collection_child"))
	collection := f.compare(t, collectionIdentifier, "C.Group", http.StatusOK)
	require.Contains(t, collection.Body.String(), `"modelType":"MultiLanguageProperty"`)
	require.NotEmpty(t, collection.Header().Get("ETag"))
	mlp := f.compare(t, collectionIdentifier, "C.Group.Unsupported", http.StatusOK)
	require.JSONEq(t, `{"idShort":"Unsupported","modelType":"MultiLanguageProperty"}`, mlp.Body.String())
	require.NotEmpty(t, mlp.Header().Get("ETag"))
	f.revoke(t)
	f.compare(t, collectionIdentifier, "C.Group", http.StatusForbidden)
	f.compare(t, collectionIdentifier, "C.Group.Unsupported", http.StatusForbidden)
}

func TestStandbyDeferredRelationshipRequiresReplayedRevocation(t *testing.T) {
	if standbyAdminDSN == "" {
		t.Skip("the PostgreSQL fixture has no dedicated physical standby")
	}
	standby, err := url.Parse(standbyAdminDSN)
	require.NoError(t, err)
	f := pointActor(t, standby)
	require.True(t, insertGrant(t, f.scope.service(t, f.scope.alpha, "alpha"), f.grant))
	allowed := f.compare(t, collectionIdentifier, "C.Group.B", http.StatusOK)
	headers := http.Header{"If-None-Match": []string{allowed.Header().Get("ETag")}}
	s := *standby
	s.Path = f.scope.url.Path
	admin := standbyDB(t, &s)
	replayControl(t.Context(), t, admin, "pg_wal_replay_pause")
	t.Cleanup(func() { replayControl(context.WithoutCancel(t.Context()), t, admin, "pg_wal_replay_resume") })
	require.Eventually(t, func() bool {
		var state string
		return readRow(t, admin, dialect.Select(goqu.Func("pg_get_wal_replay_pause_state")), &state) == nil && state == "paused"
	}, 5*time.Second, 25*time.Millisecond)
	f.revoke(t)
	forceStandbyReconnect(t, admin, f.scope.protected)
	f.compare(t, collectionIdentifier, "C.Group.B", http.StatusServiceUnavailable, headers)
	replayControl(f.context, t, admin, "pg_wal_replay_resume")
	denied := f.compare(t, collectionIdentifier, "C.Group.B", http.StatusForbidden, headers)
	require.Empty(t, denied.Header().Get("ETag"))
}
