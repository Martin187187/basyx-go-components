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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const filePublisherService = "submodelrepositoryservice"
const filePublisherScope = "joint"
const allowedProcessPolicy = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$boolean":true}}]}}`

var processBinaryDir string
var processBuildMu sync.Mutex
var builtExecutables = map[string]string{}

func processBinary(t *testing.T, name string) string {
	t.Helper()
	processBuildMu.Lock()
	defer processBuildMu.Unlock()
	if path, ok := builtExecutables[name]; ok {
		return path
	}
	bin := filepath.Join(processBinaryDir, name)
	// #nosec G204 -- Both package names are fixed at call sites and output is test-owned.
	cmd := exec.CommandContext(t.Context(), "go", "build", "-tags", "basyx_enforcement_rehearsal", "-o", bin, "../../../cmd/"+name)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	builtExecutables[name] = bin
	return bin
}

func policyProcessDSN(f *scopeFixture, role string) string {
	dsn := f.url
	dsn.User = url.UserPassword(role, "scope-integration")
	return dsn.String()
}

func startPolicyService(t *testing.T, bin string, env []string) string {
	t.Helper()
	return startPolicyServiceAtContext(t, bin, env, "")
}

func startPolicyServiceAtContext(t *testing.T, bin string, env []string, contextPath string) string {
	t.Helper()
	rt, err := testenv.NewComposeRuntime("abac-publisher-http", []testenv.PortBinding{{Name: "api", EnvVar: "POLICY_PROCESS_TEST_PORT"}})
	require.NoError(t, err)
	t.Cleanup(rt.Release)
	ctx, cancel := context.WithCancel(t.Context())
	// #nosec G204 -- Executable was built from this checkout in the test directory.
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(append(os.Environ(), env...), "SERVER_HOST=127.0.0.1", "SERVER_PORT="+strconv.Itoa(rt.Port("api")))
	log, err := os.CreateTemp(t.TempDir(), "policy-service")
	require.NoError(t, err)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		_ = log.Close()
		if t.Failed() {
			data, _ := os.ReadFile(log.Name()) // #nosec G304 G703 -- test-owned log.
			t.Log(string(data))
		}
	})
	base := rt.LocalURL("api") + contextPath
	require.Eventually(t, func() bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", nil)
		if err != nil {
			return false
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == http.StatusOK
	}, 18*time.Second, 30*time.Millisecond)
	return base
}

func TestPublisherInitializationAndReadonlyOrdinaryService(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := f.installSigningKey(t, f.protected)
	scopes := []scope{{Name: filePublisherScope, Logins: []string{f.alpha}, Controllers: []string{f.reader}, ProtectedReaders: []string{f.protected}, StartupPublisher: f.alpha}}
	require.NoError(t, f.migrateManifest(t, map[string]any{"scopes": scopes, "archivedPolicyScopes": []string{"alpha", "beta"}}))
	dir := t.TempDir()
	file := privateFile(t, dir, "rules.json", []byte(allowedProcessPolicy))
	trust := privateFile(t, dir, "trust.json", []byte("[]"))
	keyfile := privateFile(t, dir, "reader.key", []byte(hex.EncodeToString(key)))
	baseEnv := []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=" + filePublisherScope, "ABAC_POLICY_FILE_IMPORT=always",
		"OIDC_TRUSTLISTPATH=" + trust, "ABAC_MANAGEMENT_API_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off"}
	initBin := processBinary(t, "basyxconfigurationservice")
	runInit := func(login string, success bool) {
		t.Helper()
		// #nosec G204 -- Local test executable and fixed arguments.
		cmd := exec.CommandContext(t.Context(), initBin, "-publish-startup-policy-for", filePublisherService)
		cmd.Env = append(os.Environ(), baseEnv...)
		cmd.Env = append(cmd.Env, "POSTGRES_DSN="+policyProcessDSN(f, login), "ABAC_MODELPATH="+file)
		out, err := cmd.CombinedOutput()
		if success {
			require.NoError(t, err, string(out))
		} else {
			require.Error(t, err)
			require.Contains(t, string(out), "ABACPOLICY-PUBLISHER-LOGIN")
		}
	}
	runInit(f.reader, false)
	runInit(f.alpha, true)
	bin := processBinary(t, filePublisherService)
	publisherEnv := append(slices.Clone(baseEnv), "POSTGRES_DSN="+policyProcessDSN(f, f.alpha), "ABAC_MODELPATH="+file,
		"RLS_PV_PROTECTED_READER_DSN=", "RLS_PV_BINDING_KEY_FILE=")
	assertRepositoryDatabaseStartupError(t, bin, publisherEnv, "SMREPO-ENFORCEMENT-CONTROLLER")
	flagOff := append(slices.Clone(publisherEnv), "RLS_PV_ENABLED=false")
	assertRepositoryDatabaseStartupError(t, bin, flagOff, "DB-ENFORCEMENT-REQUIRED")

	env := append(slices.Clone(baseEnv), "POSTGRES_DSN="+policyProcessDSN(f, f.reader), "ABAC_MODELPATH="+filepath.Join(dir, "intentionally-absent"))
	path := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C.Group.B"
	withoutReader := append(slices.Clone(env), "RLS_PV_PROTECTED_READER_DSN=", "RLS_PV_BINDING_KEY_FILE=")
	partial := startPolicyService(t, bin, withoutReader)
	held := testenv.DoHTTP(t, http.MethodGet, partial+path, nil, nil)
	require.Equal(t, http.StatusServiceUnavailable, held.Status, string(held.Body))
	require.Contains(t, string(held.Body), "SMREPO-ENFORCEMENT-ROUTE")

	env = append(env, "RLS_PV_PROTECTED_READER_DSN="+policyProcessDSN(f, f.protected), "RLS_PV_BINDING_KEY_FILE="+keyfile)
	base := startPolicyService(t, bin, env)
	route := base + path
	read := testenv.DoHTTP(t, http.MethodGet, route, nil, nil)
	require.Equal(t, http.StatusOK, read.Status, string(read.Body))
	require.Contains(t, string(read.Body), "data-C.Group.B")
	controller := f.service(t, f.reader, filePublisherScope)
	for _, table := range []string{"abac_policy_versions", "abac_policy_rules", "abac_policy_events"} {
		var writable bool
		require.NoError(t, readRow(t, controller, dialect.Select(goqu.Func("has_any_column_privilege", "public."+table, "INSERT,UPDATE")), &writable))
		require.False(t, writable, table)
	}
	require.ErrorContains(t, readRow(t, controller, dialect.From("public.property_element").Select("value_text").Limit(1), new(string)), "permission denied")
	management := testenv.DoHTTP(t, http.MethodPost, base+"/security/abac/policy-versions", []byte("{}"), nil)
	require.Equal(t, http.StatusNotFound, management.Status, string(management.Body))
	require.NoError(t, os.WriteFile(file, []byte(strings.Replace(allowedProcessPolicy, `"$boolean":true`, `"$boolean":false`, 1)), 0600))
	runInit(f.alpha, true)
	require.Eventually(t, func() bool { return testenv.DoHTTP(t, http.MethodGet, route, nil, nil).Status == http.StatusForbidden }, 8*time.Second, 100*time.Millisecond)
	publisher := f.service(t, f.alpha, filePublisherScope)
	require.Equal(t, 2, rowCount(t, publisher, "abac_policy_versions"), "only the two explicit publications create versions")
	require.Equal(t, 1, rowCount(t, controller, "abac_policy_versions"), "the ordinary follower can inspect the currently active version")
}

const draftAdministrationPolicy = `{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["UPDATE"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/security/abac/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"reviewer"}]}},{"ACL":{"ACCESS":"ALLOW","RIGHTS":["CREATE"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/security/abac/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"curator"}]}}]}}`

func TestScopedPolicyAdministrationThroughOrdinaryService(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	historical := historicalPolicyCloneSource(t, f)
	historicalDraft, malformedDraft := storeHistoricalDrafts(t, f)
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].Readers = nil
	scopes[0].Controllers = []string{f.reader}
	scopes[0].PolicyAdmins = []string{f.protected}
	scopes[0].StartupPublisher = f.alpha
	require.NoError(t, f.migrate(t, scopes...))
	repo := func(role, name string) *abacpolicy.Repository {
		t.Helper()
		r, err := abacpolicy.NewRepository(f.service(t, role, name), name, chi.NewRouter(), "")
		require.NoError(t, err)
		return r
	}
	publisher := repo(f.alpha, "alpha")
	active, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(draftAdministrationPolicy), "manual-admin-policy")
	require.NoError(t, err)
	draft, err := publisher.ImportPolicy(t.Context(), []byte(allowedProcessPolicy), "first-draft")
	require.NoError(t, err)
	foreign, err := repo(f.beta, "beta").ImportPolicy(t.Context(), []byte(allowedProcessPolicy), "other-draft")
	require.NoError(t, err)

	dir := t.TempDir()
	issuer, sign := testTokenIssuer(t)
	token := func(subject, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": expiry.Unix()})
	}
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "policy-api"}})
	require.NoError(t, err)
	base := startPolicyService(t, processBinary(t, filePublisherService), []string{
		"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"ABAC_MANAGEMENT_API_ENABLED=true", "REBAC_ENABLED=false", "BASYX_AUDIT_IDENTITY_MODE=minimal",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_POLICY_ADMIN_DSN=" + policyProcessDSN(f, f.protected),
		"RLS_PV_POLICY_ADMIN_BINDING_KEY_FILE=" + privateFile(t, dir, "admin.key", []byte(hex.EncodeToString(key))),
	})
	post := func(subject, id, action string, status int) testenv.HTTPResult {
		t.Helper()
		route := base + "/security/abac/policy-versions/" + id + "/" + action
		res := testenv.DoHTTP(t, http.MethodPost, route, nil, map[string]string{
			"Authorization": "Bearer " + token(subject, "policy-api", time.Now().Add(time.Hour)), "X-Correlation-ID": "review-ticket",
		})
		require.Equal(t, status, res.Status, string(res.Body))
		return res
	}
	id := strconv.FormatInt(draft.VersionID, 10)
	other := strconv.FormatInt(foreign.VersionID, 10)
	post("observer", id, "reject", http.StatusNotFound)
	post("observer", other, "reject", http.StatusNotFound)
	post("reviewer", id, "activate", http.StatusServiceUnavailable)
	verifyProtectedDraftValidation(t, f, publisher, base, token, active.VersionID, draft.VersionID, foreign.VersionID, post)
	verifyHistoricalDraftValidation(t, f, post, historicalDraft, malformedDraft)
	verifyProtectedDraftImport(t, f, publisher, base, token)
	verifyPolicyAuditClient(t, f, base, issuer, sign)
	post("reviewer", other, "reject", http.StatusNotFound)
	post("reviewer", strconv.FormatInt(active.VersionID, 10), "reject", http.StatusConflict)
	admin := assertBoundPolicyAdmin(t, f, key, draft.VersionID, issuer)
	result := post("reviewer", "+00"+id, "reject", http.StatusOK)
	var got abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(result.Body, &got))
	require.Equal(t, draft.VersionID, got.VersionID)
	require.Equal(t, draft.ConfiguredPolicyHash, got.ConfiguredPolicyHash)
	require.Equal(t, abacpolicy.StatusRejected, got.Status)
	post("reviewer", id, "reject", http.StatusConflict)
	var subject, actualIssuer, correlation, source string
	var count int
	event := dialect.From("abac_policy_events").Where(goqu.C("service_scope").Eq("alpha"), goqu.C("operation").Eq("RejectPolicy"), goqu.C("version_id").Eq(draft.VersionID))
	require.NoError(t, readRow(t, f.db, event.Select(goqu.COUNT("*")), &count))
	require.Equal(t, 1, count)
	require.NoError(t, readRow(t, f.db, event.Select("actor_subject", "actor_issuer", "correlation_id", "source_ref"), &subject, &actualIssuer, &correlation, &source))
	require.Equal(t, []string{"reviewer", issuer, "review-ticket", "first-draft"}, []string{subject, actualIssuer, correlation, source})
	otherSource, err := repo(f.beta, "beta").ImportPolicyAndActivate(t.Context(), []byte(draftAdministrationPolicy), "other-publisher")
	require.NoError(t, err)
	require.Equal(t, active.PolicyID, otherSource.PolicyID)
	assertPolicyClone(t, f, publisher, historical, draft, otherSource, issuer, post)
	activeCopy := post("curator", strconv.FormatInt(active.VersionID, 10), "clone", http.StatusCreated)
	var activeDraft abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(activeCopy.Body, &activeDraft))
	require.Equal(t, active.PolicyID, activeDraft.PolicyID)
	require.Equal(t, abacpolicy.StatusStaged, activeDraft.Status)
	assertDatabaseCloneGuards(t, admin, key, issuer, active.VersionID)
	verifyProtectedDraftEdits(t, f, publisher, base, token)
	verifyProtectedPolicyActivation(t, f, publisher, base, token, post)
	verifySecuredPolicyRuleLists(t, publisher, base, token, draft.VersionID, foreign.VersionID)
	assertPolicyAdminRevoked(t, admin, publisher, key, issuer)
}

func verifyProtectedPolicyActivation(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, base string, token func(string, string, time.Time) string, post func(string, string, string, int) testenv.HTTPResult) {
	t.Helper()
	const path = "/security/abac/policy-versions"
	before, err := publisher.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	source := json.RawMessage(draftAdministrationPolicy)
	imported := postPolicySource(t, base, token, "curator", path, source, false)
	require.Equal(t, http.StatusCreated, imported.Status, string(imported.Body))
	var draft abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(imported.Body, &draft))
	id := strconv.FormatInt(draft.VersionID, 10)
	post("observer", id, "activate", http.StatusNotFound)
	activated := post("reviewer", id, "activate", http.StatusOK)
	verifyPublishedVersion(t, f, publisher, activated.Body, before.VersionID, "reviewer")
	post("reviewer", id, "activate", http.StatusConflict)
	versions, err := publisher.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	failed := postPolicySource(t, base, token, "curator", path, json.RawMessage(unqualifiedPolicy), true)
	require.Equal(t, http.StatusBadRequest, failed.Status, string(failed.Body))
	require.Contains(t, string(failed.Body), "ENFORCEMENT-POLICY-FORMULA")
	afterFailure, err := publisher.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	require.Equal(t, versions, afterFailure)
	atomic := postPolicySource(t, base, token, "curator", path, source, true)
	require.Equal(t, http.StatusCreated, atomic.Status, string(atomic.Body))
	verifyPublishedVersion(t, f, publisher, atomic.Body, draft.VersionID, "curator")
}

func verifyPublishedVersion(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, result []byte, previous int64, actor string) {
	t.Helper()
	var published abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(result, &published))
	require.NotEqual(t, previous, published.VersionID)
	require.Equal(t, abacpolicy.StatusActive, published.Status)
	require.Equal(t, actor, published.ActivatedBySubject)
	require.NotNil(t, published.ActivatedAt)
	current, err := publisher.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, published.VersionID, current.VersionID)
	superseded, err := publisher.GetPolicyVersion(t.Context(), previous)
	require.NoError(t, err)
	require.Equal(t, abacpolicy.StatusSuperseded, superseded.Status)
	assertPolicyActivationAudit(t, f, published.VersionID, previous, actor)
}

func assertPolicyActivationAudit(t *testing.T, f *scopeFixture, id, previous int64, actor string) {
	t.Helper()
	event := dialect.From("abac_policy_events").Where(goqu.C("service_scope").Eq("alpha"), goqu.C("details_json").IsNotNull())
	activation := event.Where(goqu.C("version_id").Eq(id), goqu.C("operation").Eq("ActivatePolicy"))
	var actual, correlation string
	require.NoError(t, readRow(t, f.db, activation.Select("actor_subject", "correlation_id"), &actual, &correlation))
	require.Equal(t, []string{actor, "review-ticket"}, []string{actual, correlation})
	supersede := event.Where(goqu.C("version_id").Eq(previous), goqu.C("operation").Eq("SupersedePolicyVersion"))
	var detail []byte
	require.NoError(t, readRow(t, f.db, supersede.Select("details_json"), &detail))
	require.JSONEq(t, fmt.Sprintf(`{"activating_version_id":%d,"status":"superseded"}`, id), string(detail))
}

type draftEditCase struct {
	method, path, body, actor, event string
	legacy                           func(context.Context, int64) (*abacpolicy.PolicyVersion, error)
}

func verifyProtectedDraftEdits(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, base string, token func(string, string, time.Time) string) {
	t.Helper()
	allowDelete := strings.Replace(draftAdministrationPolicy, `"RIGHTS":["UPDATE"]`, `"RIGHTS":["UPDATE","DELETE","READ"]`, 1)
	live, err := publisher.ImportPolicyAndActivate(t.Context(), []byte(allowDelete), "edit-permissions")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		result := testenv.DoHTTP(t, http.MethodGet, base+"/security/abac/active-policy", nil, map[string]string{
			"Authorization": "Bearer " + token("reviewer", "policy-api", time.Now().Add(time.Hour)),
		})
		var observed abacpolicy.PolicyVersion
		return result.Status == http.StatusOK && json.Unmarshal(result.Body, &observed) == nil && observed.VersionID == live.VersionID
	}, 8*time.Second, 50*time.Millisecond)
	legacy, err := publisher.ImportPolicy(t.Context(), []byte(draftAdministrationPolicy), "legacy-edit")
	require.NoError(t, err)
	guarded, err := publisher.ImportPolicy(t.Context(), []byte(draftAdministrationPolicy), "guarded-edit")
	require.NoError(t, err)
	request := func(tc draftEditCase, actor string, version int64) testenv.HTTPResult {
		headers := map[string]string{"Authorization": "Bearer " + token(actor, "policy-api", time.Now().Add(time.Hour)), "Content-Type": "application/json", "X-Correlation-Id": "review-ticket"}
		path := base + "/security/abac/policy-versions/+00" + strconv.FormatInt(version, 10) + tc.path
		return testenv.DoHTTP(t, tc.method, path, []byte(tc.body), headers)
	}
	for _, tc := range draftRuleEditCases(publisher) {
		t.Run(tc.event, func(t *testing.T) {
			require.Equal(t, http.StatusNotFound, request(tc, "observer", guarded.VersionID).Status)
			stage := request(tc, tc.actor, guarded.VersionID)
			require.Equal(t, http.StatusOK, stage.Status, string(stage.Body))
			reference, err := tc.legacy(t.Context(), legacy.VersionID)
			require.NoError(t, err)
			verifyEditedDraft(t, f, stage.Body, reference, tc)
		})
	}
}

func verifyEditedDraft(t *testing.T, f *scopeFixture, raw []byte, reference *abacpolicy.PolicyVersion, tc draftEditCase) {
	t.Helper()
	var got abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Equal(t, abacpolicy.StatusStaged, got.Status)
	require.Equal(t, reference.ConfiguredPolicyHash, got.ConfiguredPolicyHash)
	require.Equal(t, reference.MaterializedPolicyHash, got.MaterializedPolicyHash)
	require.Equal(t, reference.RawPolicyHash, got.RawPolicyHash)
	require.JSONEq(t, string(reference.ConfiguredPolicyJSON), string(got.ConfiguredPolicyJSON))
	var actor, correlation, hash string
	event := dialect.From("abac_policy_events").Where(goqu.C("service_scope").Eq("alpha"), goqu.C("version_id").Eq(got.VersionID), goqu.C("operation").Eq(tc.event))
	require.NoError(t, readRow(t, f.db, event.Select("actor_subject", "correlation_id", "after_policy_hash"), &actor, &correlation, &hash))
	require.Equal(t, []string{tc.actor, "review-ticket", got.ConfiguredPolicyHash}, []string{actor, correlation, hash})
}

func draftRuleEditCases(r *abacpolicy.Repository) []draftEditCase {
	const rule = `{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"/description"}],"FORMULA":{"$boolean":true}}`
	const rulePatch = `{"ACL":{"ACCESS":"ALLOW"}}`
	const attribute = `{"name":"operators","attributes":[{"CLAIM":"sub"}]}`
	const replacement = `{"name":"operators","attributes":[{"CLAIM":"role"}]}`
	const definitionPatch = `{"attributes":[{"CLAIM":"sub"},{"CLAIM":"role"}]}`
	return []draftEditCase{
		{http.MethodPost, "/rules", rule, "curator", "CreateRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.CreateRule(ctx, id, abacpolicy.RuleMutationRequest{Rule: json.RawMessage(rule)})
		}},
		{http.MethodPost, "/rules/3/duplicate", `{"position":4}`, "curator", "DuplicateRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.DuplicateRule(ctx, id, 3, 4)
		}},
		{http.MethodPost, "/rules/4/move", `{"position":3}`, "reviewer", "MoveRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.MoveRule(ctx, id, 4, 3)
		}},
		{http.MethodPut, "/rules/3/enabled", `{"enabled":false}`, "reviewer", "SetRuleEnabled", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.SetRuleEnabled(ctx, id, 3, false)
		}},
		{http.MethodPatch, "/rules/3", rulePatch, "reviewer", "PatchRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.PatchRule(ctx, id, 3, json.RawMessage(rulePatch))
		}},
		{http.MethodPut, "/rules/3", rule, "reviewer", "ReplaceRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.ReplaceRule(ctx, id, 3, json.RawMessage(rule))
		}},
		{http.MethodDelete, "/rules/3", "", "reviewer", "DeleteRule", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.DeleteRule(ctx, id, 3)
		}},
		{http.MethodPost, "/definitions/Attribute", attribute, "curator", "CreateDefinition", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.CreateDefinition(ctx, id, "attributes", json.RawMessage(attribute))
		}},
		{http.MethodPut, "/definitions/attributes/operators", replacement, "reviewer", "ReplaceDefinition", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.ReplaceDefinition(ctx, id, "attributes", "operators", json.RawMessage(replacement))
		}},
		{http.MethodPatch, "/definitions/attributes/operators", definitionPatch, "reviewer", "PatchDefinition", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.PatchDefinition(ctx, id, "attributes", "operators", json.RawMessage(definitionPatch))
		}},
		{http.MethodDelete, "/definitions/attributes/operators", "", "reviewer", "DeleteDefinition", func(ctx context.Context, id int64) (*abacpolicy.PolicyVersion, error) {
			return r.DeleteDefinition(ctx, id, "attributes", "operators")
		}},
	}
}

func storeHistoricalDrafts(t *testing.T, f *scopeFixture) (int64, int64) {
	t.Helper()
	r, err := abacpolicy.NewRepository(f.db, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	source, err := r.ImportPolicy(t.Context(), []byte(draftAdministrationPolicy), "historic-draft")
	require.NoError(t, err)
	malformed, err := r.ImportPolicy(t.Context(), []byte(draftAdministrationPolicy), "historic-undecodable-draft")
	require.NoError(t, err)
	q, args, err := dialect.Update("abac_policy_versions").Set(goqu.Record{"configured_policy_json": `{"invalid":true}`}).Where(goqu.C("version_id").Eq(malformed.VersionID)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	return source.VersionID, malformed.VersionID
}

func verifyHistoricalDraftValidation(t *testing.T, f *scopeFixture, post func(string, string, string, int) testenv.HTTPResult, source, malformed int64) {
	t.Helper()
	for _, id := range []int64{source, malformed} {
		got := post("reviewer", strconv.FormatInt(id, 10), "validate", http.StatusOK)
		var report abacpolicy.ValidationResult
		require.NoError(t, json.Unmarshal(got.Body, &report))
		require.Equal(t, id == source, report.Valid)
		events := dialect.From("abac_policy_events").Where(goqu.C("version_id").Eq(id))
		if id == source {
			require.Empty(t, report.Error)
			events = events.Where(goqu.C("operation").Eq("ValidatePolicy"))
		} else {
			require.NotEmpty(t, report.Error)
			events = events.Where(goqu.C("operation").Eq("ValidatePolicyFailed"))
		}
		var actor string
		require.NoError(t, readRow(t, f.db, events.Select("actor_subject"), &actor))
		require.Equal(t, "reviewer", actor)
	}
}

func verifyProtectedDraftImport(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, base string, token func(string, string, time.Time) string) {
	t.Helper()
	policy := json.RawMessage(draftAdministrationPolicy)
	expected, err := publisher.ImportPolicy(t.Context(), policy, "submitted")
	require.NoError(t, err)
	initial, err := publisher.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	empty := postPolicySource(t, base, token, "curator", "/security/abac/policy-versions",
		json.RawMessage(`{"AllAccessPermissionRules":{"rules":[]}}`), false)
	require.Equal(t, http.StatusBadRequest, empty.Status, string(empty.Body))
	for _, tc := range []struct {
		actor    string
		path     string
		activate bool
		status   int
	}{
		{"observer", "/security/abac/policy-versions", false, http.StatusNotFound},
		{"curator", "/security/abac/policy-versions", false, http.StatusCreated},
	} {
		got := postPolicySource(t, base, token, tc.actor, tc.path, policy, tc.activate)
		require.Equal(t, tc.status, got.Status, string(got.Body))
		if tc.status == http.StatusCreated {
			verifyImportedDraft(t, f, publisher, expected, got.Body)
		}
	}
	after, err := publisher.ListPolicyVersions(t.Context())
	require.NoError(t, err)
	require.Len(t, after, len(initial)+1)
}

func postPolicySource(t *testing.T, base string, token func(string, string, time.Time) string, actor, path string, policy json.RawMessage, activate bool) testenv.HTTPResult {
	t.Helper()
	raw, err := json.Marshal(abacpolicy.PolicyImportRequest{SourceRef: " submitted ", Policy: policy, Activate: activate})
	require.NoError(t, err)
	return testenv.DoHTTP(t, http.MethodPost, base+path, raw, map[string]string{
		"Authorization": "Bearer " + token(actor, "policy-api", time.Now().Add(time.Hour)),
		"Content-Type":  "application/json", "X-Correlation-Id": "review-ticket",
	})
}

func verifyPolicyAuditClient(t *testing.T, f *scopeFixture, base, issuer string, sign func(map[string]any) string) {
	t.Helper()
	for _, tc := range []struct {
		client any
		want   string
	}{{"   ", ""}, {42, "fallback"}, {" own-client ", "own-client"}} {
		token := func(actor, aud string, expiry time.Time) string {
			return sign(map[string]any{"iss": issuer, "aud": aud, "sub": actor, "exp": expiry.Unix(), "client_id": tc.client, "azp": "fallback"})
		}
		result := postPolicySource(t, base, token, "curator", "/security/abac/policy-versions", json.RawMessage(draftAdministrationPolicy), false)
		require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
		var draft abacpolicy.PolicyVersion
		require.NoError(t, json.Unmarshal(result.Body, &draft))
		require.Equal(t, tc.want, draft.CreatedByClientID)
		var client sql.NullString
		audit := dialect.From("abac_policy_events").Select("actor_client_id").Where(goqu.C("version_id").Eq(draft.VersionID))
		require.NoError(t, readRow(t, f.db, audit, &client))
		require.Equal(t, sql.NullString{String: tc.want, Valid: tc.want != ""}, client)
	}
}

func verifyImportedDraft(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, expected *abacpolicy.PolicyVersion, raw []byte) {
	t.Helper()
	var got abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Equal(t, abacpolicy.StatusStaged, got.Status)
	require.Equal(t, expected.ConfiguredPolicyHash, got.ConfiguredPolicyHash)
	require.Equal(t, expected.MaterializedPolicyHash, got.MaterializedPolicyHash)
	require.Equal(t, expected.RawPolicyHash, got.RawPolicyHash)
	require.Equal(t, expected.SourceRef, got.SourceRef)
	require.JSONEq(t, string(expected.ConfiguredPolicyJSON), string(got.ConfiguredPolicyJSON))
	rules, err := publisher.ListRules(t.Context(), got.VersionID)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	require.Equal(t, "curator", rules[0].CreatedBySubject)
	var actor, correlation, operation string
	events := dialect.From("abac_policy_events").Where(goqu.C("service_scope").Eq("alpha"), goqu.C("version_id").Eq(got.VersionID))
	require.NoError(t, readRow(t, f.db, events.Select("actor_subject", "correlation_id", "operation"), &actor, &correlation, &operation))
	require.Equal(t, []string{"curator", "review-ticket", "CreatePolicyVersion"}, []string{actor, correlation, operation})
}

func verifyProtectedDraftValidation(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, base string, token func(string, string, time.Time) string, active, unattested, foreign int64, post func(string, string, string, int) testenv.HTTPResult) {
	t.Helper()
	post("reviewer", strconv.FormatInt(active, 10), "validate", http.StatusConflict)
	post("reviewer", strconv.FormatInt(foreign, 10), "validate", http.StatusNotFound)
	post("reviewer", strconv.FormatInt(unattested, 10), "validate", http.StatusServiceUnavailable)
	for _, tc := range []struct {
		source string
		valid  bool
	}{{draftAdministrationPolicy, true}, {unqualifiedPolicy, false}} {
		reply := postPolicySource(t, base, token, "curator", "/security/abac/policy-versions", json.RawMessage(tc.source), false)
		require.Equal(t, http.StatusCreated, reply.Status, string(reply.Body))
		draft := new(abacpolicy.PolicyVersion)
		require.NoError(t, json.Unmarshal(reply.Body, draft))
		before, err := publisher.ListRules(t.Context(), draft.VersionID)
		require.NoError(t, err)
		id := strconv.FormatInt(draft.VersionID, 10)
		post("observer", id, "validate", http.StatusNotFound)
		r := post("reviewer", "+00"+id, "validate", http.StatusOK)
		var report abacpolicy.ValidationResult
		require.NoError(t, json.Unmarshal(r.Body, &report))
		require.Equal(t, tc.valid, report.Valid)
		after, err := publisher.ListRules(t.Context(), draft.VersionID)
		require.NoError(t, err)
		require.Equal(t, len(before), len(after))
		prior := make([]string, 0, len(before))
		var highest int64
		for _, old := range before {
			prior = append(prior, old.MatchedRuleID)
			highest = max(highest, old.RuleID)
		}
		retained := make([]string, 0, len(after))
		for _, rule := range after {
			retained = append(retained, rule.MatchedRuleID)
			require.Greater(t, rule.RuleID, highest)
		}
		require.Equal(t, prior, retained)
		verifyValidationAudit(t, f, draft, report)
		assertEditedSourceNeedsAttestation(t, f, post, draft.VersionID)
	}
	stillActive, err := publisher.GetActivePolicyVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, active, stillActive.VersionID)
}

func assertEditedSourceNeedsAttestation(t *testing.T, f *scopeFixture, post func(string, string, string, int) testenv.HTTPResult, id int64) {
	t.Helper()
	q, args, err := dialect.Update("abac_policy_versions").Set(goqu.Record{"configured_policy_json": `{"invalid":true}`}).Where(goqu.C("version_id").Eq(id)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	got := post("reviewer", strconv.FormatInt(id, 10), "validate", http.StatusServiceUnavailable)
	require.Contains(t, string(got.Body), "ABACPOLICY-VALIDATE-SOURCE")
	require.NotContains(t, string(got.Body), `"invalid":true`)
}

func verifyValidationAudit(t *testing.T, f *scopeFixture, draft *abacpolicy.PolicyVersion, report abacpolicy.ValidationResult) {
	t.Helper()
	event := dialect.From("abac_policy_events").Where(goqu.C("service_scope").Eq("alpha"), goqu.C("version_id").Eq(draft.VersionID))
	validate := event.Where(goqu.C("operation").Eq("ValidatePolicy"))
	var actor, correlation, hash string
	require.NoError(t, readRow(t, f.db, validate.Select("actor_subject", "correlation_id", "after_policy_hash"), &actor, &correlation, &hash))
	require.Equal(t, []string{"reviewer", "review-ticket", draft.ConfiguredPolicyHash}, []string{actor, correlation, hash})
	failures := event.Where(goqu.C("operation").Eq("ValidatePolicyFailed"))
	var count int
	require.NoError(t, readRow(t, f.db, failures.Select(goqu.COUNT("*")), &count))
	if report.Valid {
		require.Equal(t, 0, count)
		require.Equal(t, draft.PolicyID, report.PolicyID)
		require.Equal(t, draft.MaterializedPolicyHash, report.MaterializedPolicyHash)
		return
	}
	require.Equal(t, 1, count)
	require.Contains(t, report.Error, "ENFORCEMENT-POLICY-FORMULA")
}

func assertBoundPolicyAdmin(t *testing.T, f *scopeFixture, key []byte, version int64, issuer string) *sql.DB {
	t.Helper()
	admin, err := common.OpenPolicyAdminPool(t.Context(), common.PostgresConfig{}, policyProcessDSN(f, f.protected), filePublisherService, "alpha")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })
	for _, table := range []string{"public.abac_policy_versions", "public.abac_policy_rules", "public.abac_policy_events", "public.property_element", "basyx_enforcement.request_key", "basyx_enforcement.draft_attestation"} {
		var raw bool
		require.NoError(t, readRow(t, admin, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, table, "SELECT,INSERT,UPDATE")), &raw))
		require.False(t, raw, table)
	}
	id := strconv.FormatInt(version, 10)
	path := "/security/abac/policy-versions/" + id + "/reject"
	for _, tc := range []struct{ scope, method, path, subject string }{
		{"alpha", "POST", path, "observer"}, {"beta", "POST", path, "reviewer"},
		{"alpha", "PATCH", path, "reviewer"}, {"alpha", "POST", path + "/activate", "reviewer"},
		{"alpha", "POST", "/security/abac/policy-versions/9999/reject", "reviewer"},
	} {
		tx, err := admin.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"method": tc.method, "identifier": id, "path": tc.path, "scope": tc.scope,
			"policyAudit": map[string]any{"includeActor": false}, "claims": map[string]any{"iss": issuer, "sub": tc.subject}})
		q, args, err := dialect.From(goqu.Func("basyx_enforcement.reject_policy_draft", version)).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
		require.NoError(t, err)
		err = tx.QueryRowContext(t.Context(), q, args...).Scan(new(int))
		require.ErrorContains(t, err, "ENFORCEMENT-POLICYADMIN-DENIED")
		require.NoError(t, tx.Rollback())
	}
	return admin
}

func assertPolicyAdminRevoked(t *testing.T, admin *sql.DB, publisher *abacpolicy.Repository, key []byte, issuer string) {
	t.Helper()
	draft, err := publisher.ImportPolicy(t.Context(), []byte(allowedProcessPolicy), "revoked-review")
	require.NoError(t, err)
	id := strconv.FormatInt(draft.VersionID, 10)
	tx, err := admin.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, key, map[string]any{"method": "POST", "elementPath": "", "identifier": id, "path": "/security/abac/policy-versions/" + id + "/reject", "scope": "alpha",
		"policyAudit": map[string]any{"includeActor": true}, "claims": map[string]any{"iss": issuer, "sub": "reviewer"}})
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(allowedProcessPolicy), "revoke-policy-admin")
	require.NoError(t, err)
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.reject_policy_draft", draft.VersionID)).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
	require.NoError(t, err)
	require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, args...).Scan(new(int)), "ENFORCEMENT-POLICYADMIN-DENIED")
	current, err := publisher.GetPolicyVersion(t.Context(), draft.VersionID)
	require.NoError(t, err)
	require.Equal(t, abacpolicy.StatusStaged, current.Status)
}

func historicalPolicyCloneSource(t *testing.T, f *scopeFixture) *abacpolicy.PolicyVersion {
	t.Helper()
	legacy, err := abacpolicy.NewRepository(f.db, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	source, err := legacy.ImportPolicyAndActivate(t.Context(), []byte(draftAdministrationPolicy), "historic-source")
	require.NoError(t, err)
	fileAlias := sha256.Sum256([]byte("  " + draftAdministrationPolicy + "\n"))
	source.RawPolicyHash = hex.EncodeToString(fileAlias[:])
	q, args, err := dialect.Update("abac_policy_versions").Set(goqu.Record{"raw_policy_hash": source.RawPolicyHash}).Where(goqu.C("version_id").Eq(source.VersionID)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	return source
}

func assertPolicyClone(t *testing.T, f *scopeFixture, publisher *abacpolicy.Repository, source, rejected, foreign *abacpolicy.PolicyVersion, issuer string, post func(string, string, string, int) testenv.HTTPResult) {
	t.Helper()
	id := strconv.FormatInt(source.VersionID, 10)
	post("reviewer", id, "clone", http.StatusNotFound)
	post("curator", strconv.FormatInt(foreign.VersionID, 10), "clone", http.StatusNotFound)
	assertMutablePolicyClones(t, publisher, rejected, post)
	ctx := history.ContextWithAudit(t.Context(), history.AuditContext{ActorSubject: "curator", ActorIssuer: issuer, CorrelationID: "review-ticket"})
	expected, err := publisher.ClonePolicyVersion(ctx, source.VersionID)
	require.NoError(t, err)
	resp := post("curator", id, "clone", http.StatusCreated)
	var actual abacpolicy.PolicyVersion
	require.NoError(t, json.Unmarshal(resp.Body, &actual))
	require.NotEqual(t, expected.VersionID, actual.VersionID)
	require.Equal(t, expected.RawPolicyHash, actual.RawPolicyHash)
	byteHash := sha256.Sum256(source.ConfiguredPolicyJSON)
	require.Equal(t, hex.EncodeToString(byteHash[:]), actual.RawPolicyHash)
	require.NotEqual(t, source.RawPolicyHash, actual.RawPolicyHash)
	require.Equal(t, expected.SourceRef, actual.SourceRef)
	require.Equal(t, expected.CreatedBySubject, actual.CreatedBySubject)
	require.Equal(t, expected.CreatedByIssuer, actual.CreatedByIssuer)
	require.Equal(t, expected.PolicyID, actual.PolicyID)
	require.Equal(t, expected.MaterializedPolicyHash, actual.MaterializedPolicyHash)
	require.JSONEq(t, string(expected.MaterializedPolicyJSON), string(actual.MaterializedPolicyJSON))
	require.JSONEq(t, string(expected.ConfiguredPolicyJSON), string(actual.ConfiguredPolicyJSON))
	require.Equal(t, abacpolicy.StatusStaged, actual.Status)
	legacyRules, err := publisher.ListRules(ctx, expected.VersionID)
	require.NoError(t, err)
	clonedRules, err := publisher.ListRules(ctx, actual.VersionID)
	require.NoError(t, err)
	require.Len(t, clonedRules, 2)
	require.Len(t, legacyRules, 2)
	for i := range clonedRules {
		legacyRules[i].RuleID, legacyRules[i].VersionID, legacyRules[i].CreatedAt = clonedRules[i].RuleID, clonedRules[i].VersionID, clonedRules[i].CreatedAt
		require.Equal(t, legacyRules[i], clonedRules[i])
	}
	var actor, actualIssuer, operation, correlation string
	require.NoError(t, readRow(t, f.db, dialect.From("abac_policy_events").Select("actor_subject", "actor_issuer", "operation", "correlation_id").Where(goqu.C("version_id").Eq(actual.VersionID)), &actor, &actualIssuer, &operation, &correlation))
	require.Equal(t, []string{"curator", issuer, "CreatePolicyVersion", "review-ticket"}, []string{actor, actualIssuer, operation, correlation})
	stillActive, err := publisher.GetPolicyVersion(ctx, source.VersionID)
	require.NoError(t, err)
	require.Equal(t, abacpolicy.StatusSuperseded, stillActive.Status)
}

func assertMutablePolicyClones(t *testing.T, publisher *abacpolicy.Repository, rejected *abacpolicy.PolicyVersion, post func(string, string, string, int) testenv.HTTPResult) {
	t.Helper()
	source, err := publisher.GetPolicyVersion(t.Context(), rejected.VersionID)
	require.NoError(t, err)
	require.Equal(t, abacpolicy.StatusRejected, source.Status)
	for _, originalStatus := range []string{abacpolicy.StatusRejected, abacpolicy.StatusStaged} {
		reply := post("curator", strconv.FormatInt(source.VersionID, 10), "clone", http.StatusCreated)
		var cloned abacpolicy.PolicyVersion
		require.NoError(t, json.Unmarshal(reply.Body, &cloned))
		require.NotEqual(t, source.VersionID, cloned.VersionID)
		require.Equal(t, abacpolicy.StatusStaged, cloned.Status)
		require.JSONEq(t, string(source.ConfiguredPolicyJSON), string(cloned.ConfiguredPolicyJSON))
		require.Equal(t, source.MaterializedPolicyHash, cloned.MaterializedPolicyHash)
		original, err := publisher.GetPolicyVersion(t.Context(), source.VersionID)
		require.NoError(t, err)
		require.Equal(t, originalStatus, original.Status)
		source = cloned
	}
}

func assertDatabaseCloneGuards(t *testing.T, admin *sql.DB, key []byte, issuer string, version int64) {
	t.Helper()
	id := strconv.FormatInt(version, 10)
	for _, tc := range []struct{ subject, code string }{
		{"reviewer", "ENFORCEMENT-POLICYADMIN-DENIED"}, {"curator", "ENFORCEMENT-POLICYADMIN-CLONEMATERIALIZATION"},
	} {
		tx, err := admin.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, map[string]any{"method": "POST", "elementPath": "", "scope": "alpha", "identifier": id, "path": "/security/abac/policy-versions/" + id + "/clone",
			"policyAudit": map[string]any{"includeActor": true}, "claims": map[string]any{"iss": issuer, "sub": tc.subject}})
		q, args, err := dialect.From(goqu.Func("basyx_enforcement.clone_policy_draft", version, `{"configuredHash":"incorrect-configured-hash"}`)).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
		require.NoError(t, err)
		require.ErrorContains(t, tx.QueryRowContext(t.Context(), q, args...).Scan(new(int)), tc.code)
		require.NoError(t, tx.Rollback())
	}
}
