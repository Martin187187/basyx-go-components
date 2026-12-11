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
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	overlapRegistrar = "overlapRegistrar"
	overlapFirstPUT  = "overlapFirstPUT"
	overlapSecondPUT = "overlapSecondPUT"
	overlapSeed      = "globalDeleteFixture"
	overlapDeleter   = "globalDeleteAll"
)

func globalDescriptorOverlapRules() []map[string]any {
	rules := globalDescriptorDeleteRules()
	register := elementReadTestRule(overlapRegistrar, globalDescriptorCollection)
	register["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	rules = append(rules, register)
	for _, actor := range []string{overlapFirstPUT, overlapSecondPUT} {
		put := elementReadTestRule(actor, globalDescriptorCollection+"/*")
		put["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE", "UPDATE"}
		rules = append(rules, put)
	}
	return rules
}

func TestGlobalSubmodelDescriptorWritesSerializeAcrossServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := append(embeddedMutationEnvironment(t, f, issuer, "global-descriptor-overlaps", globalDescriptorOverlapRules()),
		"SERVER_CONTEXTPATH="+globalDescriptorContext)
	open := func(service string) environmentReadClient {
		return environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, service), env, globalDescriptorContext), issue: issue}
	}
	registry, environment := open("submodelregistryservice"), open("aasenvironmentservice")
	home, peer := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	for _, pair := range []struct {
		name          string
		first, second environmentReadClient
	}{{"registry-environment", registry, environment}, {"environment-registry", environment, registry}} {
		t.Run(pair.name, func(t *testing.T) {
			r := descriptorWriteOverlap{fixture: f, first: pair.first, second: pair.second, home: home, peer: peer, issuer: issuer}
			prefix := "urn:fixture:global-descriptor-overlap:" + pair.name
			t.Run("post-put", func(t *testing.T) { r.postPut(t, prefix+":post-put") })
			t.Run("put-put", func(t *testing.T) { r.putPut(t, prefix+":put-put", "") })
			t.Run("put-put-if-none-match", func(t *testing.T) { r.putPut(t, prefix+":put-if-none", "*") })
			t.Run("put-delete-same-validator", func(t *testing.T) { r.putDelete(t, prefix+":put-delete") })
			t.Run("post-delete", func(t *testing.T) { r.postDelete(t, prefix+":post-delete") })
		})
	}
}

type descriptorWriteOverlap struct {
	fixture       *scopeFixture
	first, second environmentReadClient
	home, peer    *sql.DB
	issuer        string
}

type descriptorOverlapRequest struct {
	service                      environmentReadClient
	method, actor, label         string
	conditionalHeader, validator string
}

func (r descriptorOverlapRequest) request(ctx context.Context, t *testing.T, id string) *http.Request {
	t.Helper()
	path := globalDescriptorPutPath(id)
	if r.method == http.MethodPost {
		path = globalDescriptorCollection
	}
	var body io.Reader
	if r.method != http.MethodDelete {
		body = bytes.NewReader(embeddedCreateBody(t, id, r.label))
	}
	request, err := http.NewRequestWithContext(ctx, r.method, r.service.base+path, body)
	require.NoError(t, err)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Authorization", "Bearer "+r.service.issue(r.actor, "environment-read", time.Now().Add(time.Hour)))
	if r.conditionalHeader != "" {
		request.Header.Set(r.conditionalHeader, r.validator)
	}
	return request
}

type descriptorOverlapReply struct {
	result testenv.HTTPResult
	err    error
}

func executeDescriptorOverlap(request *http.Request) descriptorOverlapReply {
	// #nosec G107 G704 -- request points at a local integration-test service.
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return descriptorOverlapReply{err: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return descriptorOverlapReply{result: testenv.HTTPResult{Status: response.StatusCode, Header: response.Header, Body: body}, err: err}
}

func (o descriptorWriteOverlap) overlap(t *testing.T, id string, first, second descriptorOverlapRequest) [2]testenv.HTTPResult {
	t.Helper()
	hold, err := o.fixture.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = hold.Rollback() }()
	pidQuery, _, err := dialect.Select(goqu.Func("pg_catalog.pg_backend_pid")).ToSQL()
	require.NoError(t, err)
	var holdingPID int
	require.NoError(t, hold.QueryRowContext(t.Context(), pidQuery).Scan(&holdingPID))
	lock := goqu.Func("pg_advisory_xact_lock", goqu.Func("hashtextextended", "submodel_descriptor:"+id, 0))
	query, args, err := dialect.Select(lock).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = hold.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var replies [2]chan descriptorOverlapReply
	for i, operation := range []descriptorOverlapRequest{first, second} {
		channel := make(chan descriptorOverlapReply, 1)
		replies[i] = channel
		request := operation.request(ctx, t, id)
		go func() { channel <- executeDescriptorOverlap(request) }()
	}
	o.waitForDescriptorOverlap(t, holdingPID)
	require.NoError(t, hold.Commit())
	var observed [2]testenv.HTTPResult
	for i, pending := range replies {
		reply := <-pending
		require.NoError(t, reply.err)
		observed[i] = reply.result
	}
	return observed
}

func (o descriptorWriteOverlap) waitForDescriptorOverlap(t *testing.T, holdingPID int) {
	t.Helper()
	locks := goqu.S("pg_catalog").Table("pg_locks")
	waiters := dialect.From(locks.As("waiter")).Join(locks.As("holder"), goqu.On(
		goqu.I("waiter.locktype").Eq(goqu.I("holder.locktype")), goqu.I("waiter.database").Eq(goqu.I("holder.database")),
		goqu.I("waiter.classid").Eq(goqu.I("holder.classid")), goqu.I("waiter.objid").Eq(goqu.I("holder.objid")),
		goqu.I("waiter.objsubid").Eq(goqu.I("holder.objsubid")),
	)).Select(goqu.COUNT("*")).Where(goqu.Ex{
		"holder.pid": holdingPID, "holder.granted": true, "holder.locktype": "advisory", "waiter.granted": false,
	})
	query, args, err := waiters.Prepared(true).ToSQL()
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var count int
		return o.fixture.db.QueryRowContext(t.Context(), query, args...).Scan(&count) == nil && count == 2
	}, 5*time.Second, 20*time.Millisecond, "both normal requests must wait on the reserved global identifier")
}

func assertOverlapCreated(t *testing.T, id string, request descriptorOverlapRequest, result testenv.HTTPResult) int64 {
	t.Helper()
	require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
	require.Equal(t, request.service.base+globalDescriptorPutPath(id), result.Header.Get("Location"))
	assertOverlapDocument(t, result.Body, id, request.label)
	if request.method == http.MethodPut {
		require.Empty(t, result.Header.Get("ETag"))
		return 0
	}
	tag := result.Header.Get("ETag")
	prefix, _, found := strings.Cut(strings.TrimPrefix(tag, `"`), "-")
	require.True(t, found, tag)
	revision, err := strconv.ParseInt(prefix, 10, 64)
	require.NoError(t, err)
	require.Positive(t, revision)
	require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodelDescriptor, id), revision), tag)
	return revision
}

func assertOverlapDocument(t *testing.T, raw []byte, id, label string) {
	t.Helper()
	var document struct {
		ID      string `json:"id"`
		IDShort string `json:"idShort"`
	}
	require.NoError(t, json.Unmarshal(raw, &document))
	require.Equal(t, id, document.ID)
	require.Equal(t, label, document.IDShort)
}

func (o descriptorWriteOverlap) stored(t *testing.T, id, label, owner string) (embeddedCreateState, string, testenv.HTTPResult) {
	t.Helper()
	state := globalDescriptorState(t, o.fixture, id)
	require.EqualValues(t, 1, state.rows)
	require.Positive(t, state.revision)
	uid := globalPutUUID(t, o.fixture, id)
	key := rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid)
	grants := mustGrants(t, o.home, key)
	require.Len(t, grants, 1)
	require.Equal(t, rebac.RelationOwner, grants[0].Relation)
	require.Equal(t, rebac.UserKey(o.issuer, owner), grants[0].SubjectKey)
	r := o.first.request(t, "observer", http.MethodGet, globalDescriptorPutPath(id), nil, "")
	require.Equal(t, http.StatusOK, r.Status, string(r.Body))
	assertOverlapDocument(t, r.Body, id, label)
	validator := conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodelDescriptor, id), state.revision)
	require.True(t, strings.HasPrefix(r.Header.Get("ETag"), strings.TrimSuffix(validator, `"`)+"-"), r.Header.Get("ETag"))
	return state, uid, r
}

func (o descriptorWriteOverlap) postPut(t *testing.T, id string) {
	t.Helper()
	post := descriptorOverlapRequest{service: o.first, method: http.MethodPost, actor: overlapRegistrar, label: "Registered"}
	put := descriptorOverlapRequest{service: o.second, method: http.MethodPut, actor: overlapSecondPUT, label: "Replaced"}
	out := o.overlap(t, id, post, put)
	if out[0].Status == http.StatusCreated {
		createdRevision := assertOverlapCreated(t, id, post, out[0])
		state := requireGlobalPutNoContent(t, o.fixture, id, out[1])
		require.Greater(t, state.revision, createdRevision)
		_, _, read := o.stored(t, id, put.label, post.actor)
		require.JSONEq(t, string(embeddedCreateBody(t, id, put.label)), string(read.Body))
		return
	}
	requireGlobalDescriptorDeleteStatus(t, http.StatusConflict, out[0])
	assertOverlapCreated(t, id, put, out[1])
	_, _, read := o.stored(t, id, put.label, put.actor)
	require.JSONEq(t, string(out[1].Body), string(read.Body))
}

func (o descriptorWriteOverlap) putPut(t *testing.T, id, validator string) {
	t.Helper()
	first := descriptorOverlapRequest{service: o.first, method: http.MethodPut, actor: overlapFirstPUT, label: "FirstPUT"}
	second := descriptorOverlapRequest{service: o.second, method: http.MethodPut, actor: overlapSecondPUT, label: "SecondPUT"}
	if validator != "" {
		first.conditionalHeader, first.validator = "If-None-Match", validator
		second.conditionalHeader, second.validator = "If-None-Match", validator
	}
	out := o.overlap(t, id, first, second)
	created, other := first, second
	createdReply, otherReply := out[0], out[1]
	if createdReply.Status != http.StatusCreated {
		created, other = other, created
		createdReply, otherReply = otherReply, createdReply
	}
	assertOverlapCreated(t, id, created, createdReply)
	if validator == "" {
		requireGlobalPutNoContent(t, o.fixture, id, otherReply)
		_, _, read := o.stored(t, id, other.label, created.actor)
		require.JSONEq(t, string(embeddedCreateBody(t, id, other.label)), string(read.Body))
		return
	}
	requireGlobalDescriptorDeleteStatus(t, http.StatusPreconditionFailed, otherReply)
	_, _, read := o.stored(t, id, created.label, created.actor)
	require.JSONEq(t, string(createdReply.Body), string(read.Body))
}

func (o descriptorWriteOverlap) seed(t *testing.T, id string) (embeddedCreateState, string, string) {
	t.Helper()
	verifyGlobalDescriptorCreated(t, o.fixture, o.first, overlapSeed, id, "Original", "")
	state, uid, read := o.stored(t, id, "Original", overlapSeed)
	embeddedDeleteGrant(t, o.fixture, o.issuer, "beta", rebac.TypeSubmodelDescriptor, uid, "overlapForeignOwner", rebac.RelationOwner)
	return state, uid, read.Header.Get("ETag")
}

func (o descriptorWriteOverlap) putDelete(t *testing.T, id string) {
	t.Helper()
	before, uid, validator := o.seed(t, id)
	put := descriptorOverlapRequest{service: o.first, method: http.MethodPut, actor: overlapFirstPUT, label: "Changed", conditionalHeader: "If-Match", validator: validator}
	remove := descriptorOverlapRequest{service: o.second, method: http.MethodDelete, actor: overlapDeleter, conditionalHeader: "If-Match", validator: validator}
	out := o.overlap(t, id, put, remove)
	if out[0].Status == http.StatusNoContent {
		requireGlobalPutNoContent(t, o.fixture, id, out[0])
		requireGlobalDescriptorDeleteStatus(t, http.StatusPreconditionFailed, out[1])
		after, currentUID, read := o.stored(t, id, put.label, overlapSeed)
		require.Equal(t, before.physicalID, after.physicalID)
		require.Equal(t, uid, currentUID)
		require.Greater(t, after.revision, before.revision)
		require.NotEqual(t, validator, read.Header.Get("ETag"))
		require.JSONEq(t, string(embeddedCreateBody(t, id, put.label)), string(read.Body))
		require.Len(t, mustGrants(t, o.peer, rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid)), 1)
		return
	}
	requireGlobalDescriptorDeleteStatus(t, http.StatusPreconditionFailed, out[0])
	requireGlobalDescriptorDeleteStatus(t, http.StatusNoContent, out[1])
	assertGlobalDescriptorRemoved(t, o.fixture, id, before)
	o.assertRemovedGrants(t, uid)
}

func (o descriptorWriteOverlap) postDelete(t *testing.T, id string) {
	t.Helper()
	before, uid, _ := o.seed(t, id)
	post := descriptorOverlapRequest{service: o.first, method: http.MethodPost, actor: overlapRegistrar, label: "Reregistered"}
	remove := descriptorOverlapRequest{service: o.second, method: http.MethodDelete, actor: overlapDeleter}
	out := o.overlap(t, id, post, remove)
	requireGlobalDescriptorDeleteStatus(t, http.StatusNoContent, out[1])
	o.assertRemovedGrants(t, uid)
	if out[0].Status == http.StatusConflict {
		requireGlobalDescriptorDeleteStatus(t, http.StatusConflict, out[0])
		assertGlobalDescriptorRemoved(t, o.fixture, id, before)
		return
	}
	revision := assertOverlapCreated(t, id, post, out[0])
	after, currentUID, read := o.stored(t, id, post.label, post.actor)
	require.NotEqual(t, before.physicalID, after.physicalID)
	require.NotEqual(t, uid, currentUID)
	require.Equal(t, revision, after.revision)
	require.Greater(t, revision, before.revision)
	require.JSONEq(t, string(out[0].Body), string(read.Body))
}

func (o descriptorWriteOverlap) assertRemovedGrants(t *testing.T, uid string) {
	t.Helper()
	key := rebac.ResourceKey(rebac.TypeSubmodelDescriptor, uid)
	require.Empty(t, mustGrants(t, o.home, key))
	require.Empty(t, mustGrants(t, o.peer, key))
}
