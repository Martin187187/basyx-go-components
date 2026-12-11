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
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const globalDescriptorCollection = "/submodel-descriptors"
const globalDescriptorContext = "/global-registration"

func globalDescriptorCreateRules() []map[string]any {
	create := func(actor string) map[string]any {
		rule := elementReadTestRule(actor, globalDescriptorCollection)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
		return rule
	}
	filter := func(actor, field, value string) map[string]any {
		rule := create(actor)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(field, value)}}
		return rule
	}
	point := globalDescriptorCollection + "/*"
	return []map[string]any{create("writer"), create("masked"), elementReadTestRule("observer", point),
		elementReadTestRule("masked", point, "$smdesc#idShort"),
		filter("limited", "$smdesc#idShort", "Authorized"), filter("semantic", "$smdesc#semanticId.keys[].value", "urn:create:semantic")}
}

func TestGlobalSubmodelDescriptorCreateThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	env := append(embeddedMutationEnvironment(t, f, issuer, "global-descriptor-create", globalDescriptorCreateRules()),
		"SERVER_CONTEXTPATH="+globalDescriptorContext)
	grantGlobalDescriptorCreation(t, f, issuer, "alpha", "sameScopeCreator")
	grantGlobalDescriptorCreation(t, f, issuer, "beta", "foreignCreator")
	for _, part := range []string{"submodelregistryservice", "aasenvironmentservice"} {
		t.Run(part, func(t *testing.T) {
			caseID := "urn:fixture:global-descriptor:" + part
			inline := seedInlineGlobalDescriptor(t, f, caseID, caseID+":parent")
			client := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, part), env, globalDescriptorContext), issue: issue}
			verifyGlobalDescriptorCreated(t, f, client, "masked", caseID, "Original", "")
			require.Equal(t, inline, embeddedCreateStoredState(t, f, caseID+":parent", caseID))
			verifyGlobalDescriptorDuplicate(t, f, client, caseID)
			verifyGlobalDescriptorWhitespaceDuplicate(t, f, client, strings.Repeat(" ", 2+len(part)))
			verifyConcurrentGlobalDescriptorCreate(t, f, caseID+":concurrent", client, client)
			verifyGlobalDescriptorPreconditions(t, f, client, caseID)
			verifyGlobalDescriptorCreated(t, f, client, "semantic", caseID+":semantic", "MatchedKey", "")
			verifyGlobalDescriptorCreated(t, f, client, "sameScopeCreator", caseID+":scoped", "Scoped", "")
			verifyGlobalDescriptorDenied(t, f, client, "foreignCreator", caseID+":foreign", "Foreign")
		})
	}
	t.Run("shared scope across both services", func(t *testing.T) {
		registry := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, "submodelregistryservice"), env, globalDescriptorContext), issue: issue}
		environment := environmentReadClient{base: startPolicyServiceAtContext(t, processBinary(t, "aasenvironmentservice"), env, globalDescriptorContext), issue: issue}
		verifyConcurrentGlobalDescriptorCreate(t, f, "urn:fixture:global-descriptor:shared-scope", registry, environment)
	})
}

func grantGlobalDescriptorCreation(t *testing.T, f *scopeFixture, issuer, scopeName, actor string) {
	t.Helper()
	login := f.alpha
	if scopeName == "beta" {
		login = f.beta
	}
	edge := grant(rebac.RepositoryKey(rebac.TypeSubmodelDescriptor))
	edge.SubjectIssuer, edge.SubjectName, edge.Relation = issuer, actor, "creator"
	edge.SubjectKey = rebac.UserKey(issuer, actor)
	require.True(t, insertGrant(t, f.service(t, login, scopeName), edge))
}

func seedInlineGlobalDescriptor(t *testing.T, f *scopeFixture, child, parent string) embeddedCreateState {
	t.Helper()
	var owner model.AssetAdministrationShellDescriptor
	require.NoError(t, owner.UnmarshalJSON([]byte(shellPointDocument)))
	owner.Id, owner.SubmodelDescriptors[0].Id = parent, child
	err := insertShellDescriptorFixture(common.ContextWithConfig(t.Context(), &common.Config{}), f.db, owner)
	require.NoError(t, err)
	existing := embeddedCreateStoredState(t, f, parent, child)
	require.EqualValues(t, 1, existing.rows)
	return existing
}

func globalDescriptorState(t *testing.T, f *scopeFixture, id string) embeddedCreateState {
	t.Helper()
	rows := dialect.From("submodel_descriptor").Where(goqu.C("id").Eq(id), goqu.C("aas_descriptor_id").IsNull())
	revision := dialect.From("resource_revision").Select("revision").Where(goqu.C("kind").Eq("submodelDescriptor"), goqu.C("identifier").Eq(id))
	var state embeddedCreateState
	require.NoError(t, readRow(t, f.db, rows.Select(goqu.COUNT("*"), goqu.Func("coalesce", goqu.MAX("descriptor_id"), 0)), &state.rows, &state.physicalID))
	require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("coalesce", revision, 0)), &state.revision))
	return state
}

func postGlobalDescriptor(t *testing.T, client environmentReadClient, actor, id, label, name, value string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if name != "" && value != "" {
		headers[name] = value
	}
	return testenv.DoHTTP(t, http.MethodPost, client.base+globalDescriptorCollection, embeddedCreateBody(t, id, label), headers)
}

func verifyGlobalDescriptorCreated(t *testing.T, f *scopeFixture, client environmentReadClient, actor, id, label, ifMatch string) {
	t.Helper()
	require.Empty(t, globalDescriptorState(t, f, id))
	res := postGlobalDescriptor(t, client, actor, id, label, "If-Match", ifMatch)
	require.Equal(t, http.StatusCreated, res.Status, string(res.Body))
	path := globalDescriptorCollection + "/" + common.EncodeString(id)
	require.Equal(t, client.base+path, res.Header.Get("Location"))
	require.NotEmpty(t, res.Header.Get("ETag"))
	state := globalDescriptorState(t, f, id)
	require.EqualValues(t, 1, state.rows)
	require.NotZero(t, state.physicalID)
	require.Positive(t, state.revision)
	require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodelDescriptor, id), state.revision), res.Header.Get("ETag"))
	var document map[string]any
	require.NoError(t, json.Unmarshal(res.Body, &document))
	require.Equal(t, id, document["id"])
	require.Equal(t, label, document["idShort"])
	observed := client.request(t, "observer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, observed.Status, string(observed.Body))
	require.JSONEq(t, string(res.Body), string(observed.Body))
}

func verifyGlobalDescriptorDenied(t *testing.T, f *scopeFixture, client environmentReadClient, actor, id, label string) testenv.HTTPResult {
	t.Helper()
	before := globalDescriptorState(t, f, id)
	res := postGlobalDescriptor(t, client, actor, id, label, "", "")
	require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("Location"))
	require.Empty(t, res.Header.Get("ETag"))
	require.Equal(t, before, globalDescriptorState(t, f, id))
	return res
}

func verifyGlobalDescriptorDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient, id string) {
	t.Helper()
	verifyGlobalDescriptorDenied(t, f, client, "observer", id+":read-only", "Denied")
	existing := verifyGlobalDescriptorDenied(t, f, client, "limited", id, "Authorized")
	proposed := verifyGlobalDescriptorDenied(t, f, client, "limited", id+":outside-policy", "Denied")
	require.Equal(t, globalDescriptorErrorMessages(t, existing.Body), globalDescriptorErrorMessages(t, proposed.Body))
	permitted := id + ":authorized"
	verifyGlobalDescriptorCreated(t, f, client, "limited", permitted, "Authorized", "")
	before := globalDescriptorState(t, f, permitted)
	original := client.request(t, "observer", http.MethodGet, globalDescriptorCollection+"/"+common.EncodeString(permitted), nil, "")
	res := postGlobalDescriptor(t, client, "limited", permitted, "DisallowedProposedName", "", "")
	require.Equal(t, http.StatusConflict, res.Status, string(res.Body))
	require.Empty(t, res.Header.Get("Location"))
	require.Empty(t, res.Header.Get("ETag"))
	require.Equal(t, before, globalDescriptorState(t, f, permitted))
	retained := client.request(t, "observer", http.MethodGet, globalDescriptorCollection+"/"+common.EncodeString(permitted), nil, "")
	require.Equal(t, original.Body, retained.Body)
	require.Equal(t, original.Header.Get("ETag"), retained.Header.Get("ETag"))
}

func globalDescriptorErrorMessages(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var parsed struct {
		Messages []map[string]any `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &parsed))
	require.NotEmpty(t, parsed.Messages)
	for _, message := range parsed.Messages {
		delete(message, "timestamp")
	}
	return parsed.Messages
}

func verifyGlobalDescriptorPreconditions(t *testing.T, f *scopeFixture, client environmentReadClient, id string) {
	t.Helper()
	for _, condition := range []struct{ header, value string }{{"If-None-Match", "*"}, {"If-Match", `"client-tag"`}} {
		missing := id + ":precondition"
		res := postGlobalDescriptor(t, client, "writer", missing, "Precondition", condition.header, condition.value)
		require.Equal(t, http.StatusPreconditionFailed, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("Location"))
		require.Empty(t, res.Header.Get("ETag"))
		require.Empty(t, globalDescriptorState(t, f, missing))
	}
	verifyGlobalDescriptorCreated(t, f, client, "writer", id+":wildcard", "Created", "*")
}

func verifyGlobalDescriptorWhitespaceDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient, id string) {
	t.Helper()
	created := postGlobalDescriptor(t, client, "writer", id, "Original", "", "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	before := globalDescriptorState(t, f, id)
	repeated := postGlobalDescriptor(t, client, "writer", id, "Repeated", "", "")
	require.Equal(t, http.StatusInternalServerError, repeated.Status, string(repeated.Body))
	require.Equal(t, []map[string]any{{
		"code": "500", "correlationId": "SMR-500-DefaultErrorHandler-InternalServerError-Service", "messageType": "Error",
		"text": `ERROR: duplicate key value violates unique constraint "ux_smd_id_null_aas" (SQLSTATE 23505)`,
	}}, globalDescriptorErrorMessages(t, repeated.Body))
	require.Empty(t, repeated.Header.Get("ETag"))
	require.Empty(t, repeated.Header.Get("Location"))
	require.EqualValues(t, 1, before.rows)
	require.Equal(t, before, globalDescriptorState(t, f, id))
}

type globalDescriptorContender struct {
	reply *http.Response
	err   error
}

func verifyConcurrentGlobalDescriptorCreate(t *testing.T, f *scopeFixture, id string, first, second environmentReadClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	hold, err := f.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = hold.Rollback() }()
	lock := goqu.Func("pg_advisory_xact_lock", goqu.Func("hashtextextended", "submodel_descriptor:"+id, 0))
	sql, args, err := dialect.Select(lock).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = hold.ExecContext(ctx, sql, args...)
	require.NoError(t, err)
	replies := make(chan globalDescriptorContender, 2)
	for _, contender := range []struct {
		label  string
		client environmentReadClient
	}{{"First", first}, {"Second", second}} {
		body := embeddedCreateBody(t, id, contender.label)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, contender.client.base+globalDescriptorCollection, bytes.NewReader(body))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+contender.client.issue("writer", "environment-read", time.Now().Add(time.Hour)))
		go func() {
			reply, requestErr := http.DefaultClient.Do(request)
			replies <- globalDescriptorContender{reply: reply, err: requestErr}
		}()
	}
	require.Eventually(t, func() bool {
		ownDB := dialect.From(goqu.S("pg_catalog").Table("pg_database")).Select("oid").
			Where(goqu.C("datname").Eq(goqu.Func("current_database")))
		waiters := dialect.From(goqu.S("pg_catalog").Table("pg_locks")).Select(goqu.COUNT("*")).
			Where(goqu.C("database").Eq(ownDB), goqu.C("locktype").Eq("advisory"), goqu.C("granted").IsFalse())
		var count int
		return readRow(t, f.db, waiters, &count) == nil && count == 2
	}, 8*time.Second, 25*time.Millisecond)
	require.NoError(t, hold.Commit())
	verifyGlobalDescriptorContenders(t, f, id, replies, first, second)
}

func verifyGlobalDescriptorContenders(t *testing.T, f *scopeFixture, id string, replies <-chan globalDescriptorContender, first, second environmentReadClient) {
	t.Helper()
	var created []byte
	var validator string
	var statuses []int
	for range 2 {
		res := <-replies
		require.NoError(t, res.err)
		body, err := io.ReadAll(res.reply.Body)
		require.NoError(t, err)
		require.NoError(t, res.reply.Body.Close())
		statuses = append(statuses, res.reply.StatusCode)
		if res.reply.StatusCode == http.StatusCreated {
			created, validator = body, res.reply.Header.Get("ETag")
		} else {
			require.Empty(t, res.reply.Header.Get("ETag"), string(body))
			require.Empty(t, res.reply.Header.Get("Location"), string(body))
		}
	}
	require.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, statuses)
	state := globalDescriptorState(t, f, id)
	require.EqualValues(t, 1, state.rows)
	require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodelDescriptor, id), state.revision), validator)
	path := globalDescriptorCollection + "/" + common.EncodeString(id)
	stored := first.request(t, "observer", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
	require.JSONEq(t, string(created), string(stored.Body))
	representation := stored.Header.Get("ETag")
	require.True(t, strings.HasPrefix(representation, strings.TrimSuffix(validator, `"`)+"-"), representation)
	cached := second.request(t, "observer", http.MethodGet, path, nil, representation)
	require.Equal(t, http.StatusNotModified, cached.Status, string(cached.Body))
	require.Equal(t, representation, cached.Header.Get("ETag"))
}
