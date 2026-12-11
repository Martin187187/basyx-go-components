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
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func appendFixturePolicy() map[string]any {
	rule := elementReadTestRule("appendAuthor", "/shells/*/submodel-refs", "$aas#submodels[]")
	rule["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$aas#idShort", "Allowed")}}
	return rule
}

func TestProtectedShellReferenceAppend(t *testing.T) {
	f, home, issuer, repo, environment, key := directCreateProcesses(t, "aasrepositoryservice", []any{appendFixturePolicy()})
	peer := f.service(t, f.beta, "beta")
	for _, role := range []string{f.reader, f.protected, f.old} {
		var execute bool
		q := dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement.append_shell_reference(text)", "EXECUTE"))
		require.NoError(t, readRow(t, f.db, q, &execute))
		require.Equal(t, role == f.old, execute)
	}
	runShellAppendContract(t, f, home, peer, issuer, repo, environment)
	verifyProtectedAppendDenials(t, f, home, issuer, repo, environment, key)
}

func verifyProtectedAppendDenials(t *testing.T, f *scopeFixture, home *sql.DB, issuer string, repo, environment environmentReadClient, key []byte) {
	t.Helper()
	const id = "urn:append:restricted"
	seedAppendShell(t, f, id, "Restricted", nil)
	g := linkedResourceGrant(t, f, rebac.TypeAAS, id, issuer, "authorized")
	g.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, home, g))
	ref := createReference("ModelReference", referenceKey("Submodel", "urn:append:denied"))
	encoded, err := json.Marshal(ref)
	require.NoError(t, err)
	token := repo.issue("appendAuthor", "environment-read", time.Now().Add(time.Hour))
	check := func(api environmentReadClient, condition string) appendDenial {
		t.Helper()
		before := snapshotAppendState(t, f, id)
		headers := map[string]string{"Authorization": "Bearer " + token}
		switch condition {
		case "stale":
			headers["If-Match"] = `"old"`
		case "absent":
			headers["If-None-Match"] = "*"
		}
		denied := testenv.DoHTTP(t, http.MethodPost, api.base+"/shells/"+common.EncodeString(id)+"/submodel-refs", encoded, headers)
		require.Equal(t, before, snapshotAppendState(t, f, id))
		return appendDenialDiagnostic(t, denied)
	}
	deniedByDB := func() shellWriterDiagnostic {
		return deniedFixedShellPost(t, f, key, issuer, "appendAuthor", id, "/shells/"+common.EncodeString(id)+"/submodel-refs",
			"basyx_enforcement.append_shell_reference", "ENFORCEMENT-APPENDREF-DENIED", encoded)
	}
	initial := snapshotAppendState(t, f, id)
	first := deniedByDB()
	previous := check(repo, "")
	checkBoth := func() {
		for _, api := range []environmentReadClient{repo, environment} {
			for _, condition := range []string{"", "stale", "absent"} {
				require.Equal(t, previous, check(api, condition))
			}
		}
	}
	checkBoth()
	require.Equal(t, initial, snapshotAppendState(t, f, id))
	require.Equal(t, 201, appendToShell(t, environment, "authorized", id, ref, "", "").Status)
	committed := snapshotAppendState(t, f, id)
	require.Equal(t, 1, committed.heads)
	require.Equal(t, 1, committed.keys)
	require.Equal(t, 1, committed.payloads)
	require.Equal(t, 409, appendToShell(t, repo, "authorized", id, ref, "", "").Status)
	checkBoth()
	require.Equal(t, first, deniedByDB())
	require.Equal(t, committed, snapshotAppendState(t, f, id))
}

type appendDenial struct {
	diagnostic                   string
	etag, lastModified, location string
}

func appendDenialDiagnostic(t *testing.T, res testenv.HTTPResult) appendDenial {
	t.Helper()
	require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	var body struct {
		Messages []map[string]string `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(res.Body, &body))
	require.Len(t, body.Messages, 1)
	message := body.Messages[0]
	require.Equal(t, "403", message["code"])
	require.NotEmpty(t, message["correlationId"])
	require.Equal(t, "403 Denied: AASREPO-APPENDREF-DENIED Shell reference creation is not permitted", message["text"])
	require.NotEmpty(t, message["timestamp"])
	delete(message, "timestamp")
	raw, err := json.Marshal(message)
	require.NoError(t, err)
	d := appendDenial{string(raw), res.Header.Get("ETag"), res.Header.Get("Last-Modified"), res.Header.Get("Location")}
	require.Empty(t, d.etag)
	require.Empty(t, d.lastModified)
	require.Empty(t, d.location)
	return d
}

type appendPersistedState struct {
	revision              sql.NullInt64
	sequence              int64
	heads, keys, payloads int
	references            []map[string]any
}

func snapshotAppendState(t *testing.T, f *scopeFixture, id string) appendPersistedState {
	t.Helper()
	owner := dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(id))
	heads := dialect.From("aas_submodel_reference").Where(goqu.C("aas_id").In(owner))
	members := heads.Select("id")
	keys := dialect.From("aas_submodel_reference_key").Where(goqu.C("reference_id").In(members))
	payloads := dialect.From("aas_submodel_reference_payload").Where(goqu.C("reference_id").In(members))
	revision := dialect.From("resource_revision").Select("revision").Where(goqu.Ex{"kind": "aas", "identifier": id})
	seq := dialect.From("basyx_resource_revision_seq").Select("last_value")
	count := goqu.COUNT("*")
	query := dialect.Select(revision, seq, heads.Select(count), keys.Select(count), payloads.Select(count))
	var state appendPersistedState
	require.NoError(t, readRow(t, f.db, query, &state.revision, &state.sequence, &state.heads, &state.keys, &state.payloads))
	state.references = appendStoredRefs(t, f, id)
	return state
}

func TestOrdinaryShellReferenceAppend(t *testing.T) {
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{appendFixturePolicy()}}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=true", "GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=append-reference-test", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy), "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	repo := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasrepositoryservice"), env), issue: issue}
	environment := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	runShellAppendContract(t, f, f.db, nil, issuer, repo, environment)
}

func seedAppendShell(t *testing.T, f *scopeFixture, id, short string, refs []types.IReference) {
	t.Helper()
	asset := types.NewAssetInformation(types.AssetKindInstance)
	global := "urn:asset:" + id
	asset.SetGlobalAssetID(&global)
	shell := types.NewAssetAdministrationShell(id, asset)
	shell.SetIDShort(&short)
	shell.SetSubmodels(refs)
	persistShellFixture(t, f, shell)
}

func appendToShell(t *testing.T, api environmentReadClient, actor, id string, ref any, match, none string) testenv.HTTPResult {
	t.Helper()
	raw, err := json.Marshal(ref)
	require.NoError(t, err)
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	if none != "" {
		headers["If-None-Match"] = none
	}
	return testenv.DoHTTP(t, http.MethodPost, api.base+"/shells/"+common.EncodeString(id)+"/submodel-refs", raw, headers)
}

func appendRootRevision(t *testing.T, f *scopeFixture, id string) int64 {
	t.Helper()
	var revision int64
	require.NoError(t, readRow(t, f.db, dialect.From("resource_revision").Select("revision").Where(goqu.Ex{"kind": "aas", "identifier": id}), &revision))
	return revision
}

func appendStoredRefs(t *testing.T, f *scopeFixture, id string) []map[string]any {
	t.Helper()
	q := dialect.From(goqu.T("aas_submodel_reference").As("r")).
		Join(goqu.T("aas").As("a"), goqu.On(goqu.I("a.id").Eq(goqu.I("r.aas_id")))).
		Join(goqu.T("aas_submodel_reference_payload").As("p"), goqu.On(goqu.I("r.id").Eq(goqu.I("p.reference_id")))).
		Select(goqu.L("coalesce(jsonb_agg(? ORDER BY ?),'[]'::jsonb)", goqu.I("p.parent_reference_payload"), goqu.I("r.position"))).Where(goqu.I("a.aas_id").Eq(id))
	var raw string
	require.NoError(t, readRow(t, f.db, q, &raw))
	var result []map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &result))
	return result
}

func runShellAppendContract(t *testing.T, f *scopeFixture, home, peer *sql.DB, issuer string, repo, environment environmentReadClient) {
	t.Helper()
	target := "urn:append:existing-submodel"
	storeMetadataFixture(t, f, types.NewSubmodel(target))
	grant := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "targetOwner")
	grant.Relation = rebac.RelationOwner
	require.True(t, insertGrant(t, home, grant))
	const prior = "urn:append:prior"
	initial := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, target)})
	seedAppendShell(t, f, prior, "Prior", []types.IReference{initial})
	shellFixtureApproval(t, home, grant.ObjectUUID, shellCreateUUID(t, f, prior), true)
	before := snapshotShellTarget(t, home, grant.ObjectUUID)
	for name, api := range map[string]environmentReadClient{"repo": repo, "environment": environment} {
		id := "urn:append:" + name
		seedAppendShell(t, f, id, "Allowed", nil)
		verifyOrdinaryAppendSequence(t, f, api, id, target)
		require.Equal(t, before, snapshotShellTarget(t, home, grant.ObjectUUID))
		verifyAppendEditor(t, f, home, peer, api, id, issuer)
	}
	verifyAppendRace(t, f, repo, environment)
	verifyImportedAppend(t, f, repo)
}

func verifyOrdinaryAppendSequence(t *testing.T, f *scopeFixture, api environmentReadClient, id, target string) {
	t.Helper()
	key := func(value string) map[string]any {
		return createReference("ModelReference", referenceKey("Submodel", value))
	}
	multiple := createReference("ExternalReference", referenceKey("GlobalReference", "urn:first"), referenceKey("GlobalReference", "urn:second"))
	multiple["referredSemanticId"] = createReference("ExternalReference", referenceKey("GlobalReference", "urn:semantic"))
	a := appendToShell(t, api, "appendAuthor", id, multiple, "", "")
	require.Equal(t, 201, a.Status, string(a.Body))
	encoded, err := json.Marshal(multiple)
	require.NoError(t, err)
	require.JSONEq(t, string(encoded), string(a.Body))
	current := appendRootRevision(t, f, id)
	tag := conditional.ConcurrencyETag(conditional.Ref(conditional.KindAAS, id), current)
	require.Equal(t, tag, a.Header.Get("ETag"))
	require.Contains(t, a.Header.Get("Location"), "/shells/"+common.EncodeString(id)+"/submodel-refs")
	require.Equal(t, 409, appendToShell(t, api, "appendAuthor", id, key("urn:second"), "\"stale\"", "").Status)
	require.Equal(t, 412, appendToShell(t, api, "appendAuthor", id, key(target), "\"stale\"", "").Status)
	require.Equal(t, 412, appendToShell(t, api, "appendAuthor", id, key(target), "", "*").Status)
	require.Equal(t, current, appendRootRevision(t, f, id))
	require.Len(t, appendStoredRefs(t, f, id), 1)
	b := appendToShell(t, api, "appendAuthor", id, key(target), tag, "")
	require.Equal(t, 201, b.Status, string(b.Body))
	require.NotEqual(t, tag, b.Header.Get("ETag"))
	require.Equal(t, 201, appendToShell(t, api, "appendAuthor", id, key("urn:append:missing"), "*", "").Status)
	require.Equal(t, 404, appendToShell(t, api, "appendAuthor", "urn:append:missing-shell", key(target), "", "").Status)
	refs, err := json.Marshal([]any{multiple, key(target), key("urn:append:missing")})
	require.NoError(t, err)
	stored, err := json.Marshal(appendStoredRefs(t, f, id))
	require.NoError(t, err)
	require.JSONEq(t, string(refs), string(stored))
}

func verifyAppendEditor(t *testing.T, f *scopeFixture, home, peer *sql.DB, api environmentReadClient, id, issuer string) {
	t.Helper()
	grant := linkedResourceGrant(t, f, rebac.TypeAAS, id, issuer, "scopedEditor")
	grant.Relation = rebac.RelationEditor
	ref := func(value string) map[string]any {
		return createReference("ModelReference", referenceKey("Submodel", value))
	}
	if peer != nil {
		require.True(t, insertGrant(t, peer, grant))
	}
	require.Equal(t, 403, appendToShell(t, api, "scopedEditor", id, ref("urn:append:editor"), "", "").Status)
	require.True(t, insertGrant(t, home, grant))
	res := appendToShell(t, api, "scopedEditor", id, ref("urn:append:editor"), "", "")
	require.Equal(t, 201, res.Status, string(res.Body))
	removeTestGrant(t, home, grant)
	require.Equal(t, 403, appendToShell(t, api, "scopedEditor", id, ref("urn:append:revoked"), "", "").Status)
	require.Len(t, appendStoredRefs(t, f, id), 4)
}

func verifyAppendRace(t *testing.T, f *scopeFixture, repo, environment environmentReadClient) {
	t.Helper()
	const id = "urn:append:race"
	seedAppendShell(t, f, id, "Allowed", nil)
	start := make(chan struct{})
	statuses := make([]int, 2)
	var workers sync.WaitGroup
	for i, api := range []environmentReadClient{repo, environment} {
		workers.Go(func() {
			<-start
			statuses[i] = appendToShell(t, api, "appendAuthor", id, createReference("ModelReference", referenceKey("Submodel", "urn:same")), "", "").Status
		})
	}
	close(start)
	workers.Wait()
	slices.Sort(statuses)
	require.Equal(t, []int{201, 409}, statuses)
	require.Len(t, appendStoredRefs(t, f, id), 1)
}

func verifyImportedAppend(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	const id = "urn:append:imported"
	mk := func(identifier string) types.IReference {
		return types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, identifier)})
	}
	seedAppendShell(t, f, id, "Allowed", []types.IReference{mk("urn:older"), mk("urn:newer")})
	owner := dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(id))
	query, args, err := dialect.Update("aas_submodel_reference").Set(goqu.Record{"position": 9}).
		Where(goqu.C("aas_id").In(owner), goqu.C("position").Eq(0)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	query, args, err = dialect.Delete("resource_revision").Where(goqu.Ex{"kind": "aas", "identifier": id}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	sequence := func() int64 {
		var n int64
		require.NoError(t, readRow(t, f.db, dialect.From("basyx_resource_revision_seq").Select("last_value"), &n))
		return n
	}
	before := sequence()
	proposal := createReference("ModelReference", referenceKey("Submodel", "urn:appended"))
	require.Equal(t, 412, appendToShell(t, api, "appendAuthor", id, proposal, `"stale"`, "").Status)
	require.Equal(t, before, sequence())
	var rows int
	revision := dialect.From("resource_revision").Where(goqu.Ex{"kind": "aas", "identifier": id})
	require.NoError(t, readRow(t, f.db, revision.Select(goqu.COUNT("*")), &rows))
	require.Zero(t, rows)
	resource := conditional.Ref(conditional.KindAAS, id)
	res := appendToShell(t, api, "appendAuthor", id, proposal, conditional.ConcurrencyETag(resource, 0), "")
	require.Equal(t, 201, res.Status, string(res.Body))
	require.Equal(t, before+2, appendRootRevision(t, f, id))
	require.Equal(t, conditional.ConcurrencyETag(resource, before+2), res.Header.Get("ETag"))
	var positions string
	q := dialect.From("aas_submodel_reference").Select(goqu.L("jsonb_agg(? ORDER BY ?)", goqu.C("position"), goqu.C("id"))).Where(goqu.C("aas_id").In(owner))
	require.NoError(t, readRow(t, f.db, q, &positions))
	require.JSONEq(t, "[9,1,10]", positions)
}
