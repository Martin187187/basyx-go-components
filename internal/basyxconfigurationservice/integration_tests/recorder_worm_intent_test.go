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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/evidence"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type lostProviderReceipt struct{ *history.S3EvidenceStore }

func (p lostProviderReceipt) PutArtifact(ctx context.Context, artifact history.EvidenceArtifact) (*history.EvidenceReceipt, error) {
	_, err := p.S3EvidenceStore.PutArtifact(ctx, artifact)
	if err != nil {
		return nil, err
	}
	return nil, errors.New("TEST-WORM-RESPONSE retained provider version, acknowledgement lost")
}

func TestRecorderWORMIntentSurvivesRollback(t *testing.T) {
	if recorderStorageURL == "" {
		t.Skip("native PostgreSQL fixture requires BASYX_RECORDER_IT_S3_ENDPOINT; standard Compose includes MinIO")
	}
	f := newFixture(t)
	seedProtectedMutation(t, f.db)
	key := f.installSigningKey(t, f.protected)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "prepare_evidence_inspector"))
	scopes := f.split()
	scopes[0].Readers = nil
	scopes[0].RecorderInspectors = []string{f.reader}
	scopes[1].RecorderInspectors = []string{f.old}
	scopes[0].Recorders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(protectedMutationPolicy), "worm-intent-test")
	require.NoError(t, err)
	id := uuid.NewString()
	body := `"next"`
	digest := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(digest[:])
	envelope := map[string]any{"method": "PATCH", "scope": "alpha", "path": "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value", "identifier": protectedMutationSM,
		"elementPath": "Reading", "attemptID": id, "intentHash": hash, "mutationHash": hash, "claims": map[string]string{"sub": "writer"}, "subjectKeys": []string{}, "recordingProfile": "worm-qualification"}
	actor := f.service(t, f.protected, "alpha")
	begin := func(ctx context.Context) (*sql.Tx, error) {
		tx, err := actor.BeginTx(ctx, nil)
		if err == nil {
			bindReadTestEnvelope(t, tx, key, envelope)
		}
		return tx, err
	}
	reserve, err := begin(t.Context())
	require.NoError(t, err)
	var lease string
	recorderSQL(t, reserve, dialect.From(goqu.Func("basyx_enforcement.recorder_attempt", true)).Select("lease"), &lease)
	require.NoError(t, reserve.Commit())
	mutation, err := begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = mutation.Rollback() }()
	var ignored any
	recorderSQL(t, mutation, dialect.Select(goqu.Func("basyx_enforcement.recorder_claim", lease)), &ignored)
	var revision int64
	recorderSQL(t, mutation, dialect.From(goqu.Func("basyx_enforcement.patch_property_scalar_value", protectedMutationSM, "Reading", body)).Select("current_revision"), &revision)
	require.Positive(t, revision)
	store, client, bucket := newRecorderObjectStore(t)
	j := evidence.Journal{Provider: store, Begin: begin, Attempt: id, Lease: lease}
	artifact := history.EvidenceArtifact{ArtifactType: "recorder-fixture", ObjectKey: "events/first.json", ContentType: "application/json", Data: []byte(`{"value":"new"}`), LegalHold: true}
	confirmed, err := j.PutArtifact(t.Context(), artifact)
	require.NoError(t, err)
	require.NotEmpty(t, confirmed.Reference.VersionID)
	artifact.ObjectKey = "events/lost.json"
	j.Provider = lostProviderReceipt{store}
	_, err = j.PutArtifact(t.Context(), artifact)
	require.ErrorContains(t, err, "RECORDER-EVIDENCE-UNCONFIRMED")
	_, err = j.PutArtifact(t.Context(), artifact)
	require.ErrorContains(t, err, "ENFORCEMENT-RECORDER-ARTIFACTREPLAY")
	require.NoError(t, mutation.Rollback())
	prior, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.False(t, exists)
	require.Zero(t, prior)
	terminal, err := begin(t.Context())
	require.NoError(t, err)
	recorderSQL(t, terminal, dialect.Select(goqu.Func("basyx_enforcement.recorder_finish", 500, nil, lease)), &ignored)
	require.NoError(t, terminal.Commit())
	var status int
	require.NoError(t, readRow(t, f.db, dialect.From(goqu.S("basyx_enforcement").Table("recorder_receipt")).Select("status").Where(goqu.C("attempt_id").Eq(id)), &status))
	require.EqualValues(t, 500, status)
	seen := map[string]bool{}
	query, args, err := dialect.From(goqu.S("basyx_enforcement").Table("recorder_artifact_intent")).Select("intent_id", "expected", "version_id").Where(goqu.C("attempt_id").Eq(id)).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var intent string
		var raw []byte
		var stored sql.NullString
		require.NoError(t, rows.Scan(&intent, &raw, &stored))
		var expected evidence.Expected
		require.NoError(t, json.Unmarshal(raw, &expected))
		findings, err := evidence.Reconcile(t.Context(), client, store, id, intent, expected, status, "")
		require.NoError(t, err)
		require.Len(t, findings, 1)
		require.Equal(t, "orphan-retained", findings[0].State)
		require.NotEmpty(t, findings[0].Version)
		if expected.Key == "events/first.json" {
			require.Equal(t, stored.String, findings[0].Version)
		} else {
			require.False(t, stored.Valid)
		}
		seen[expected.Key] = true
	}
	require.NoError(t, rows.Err())
	require.Len(t, seen, 2)
	require.Equal(t, 2, countRetainedVersions(t, client, bucket))
	checkInspectorScope(t, f, id)
	checkInspectorCLI(t, f, id, bucket)
}

func recorderSQL(t *testing.T, tx *sql.Tx, q *goqu.SelectDataset, results ...any) {
	t.Helper()
	query, args, err := q.Prepared(true).ToSQL()
	require.NoError(t, err)
	require.NoError(t, tx.QueryRowContext(t.Context(), query, args...).Scan(results...))
}

func checkInspectorCLI(t *testing.T, f *scopeFixture, id, bucket string) {
	t.Helper()
	dir := t.TempDir()
	config := map[string]any{"abac": map[string]any{"enabled": true, "policyScope": "alpha"},
		"history": map[string]any{"mode": "audit", "evidence": map[string]any{"provider": "s3", "bucket": bucket, "prefix": "events", "region": "us-east-1", "endpoint": recorderStorageURL, "usePathStyle": true,
			"accessKeyId": "recorder-fixture", "secretAccessKey": "recorder-fixture-secret", "retentionMode": "compliance", "retentionDays": 1}}}
	raw, err := json.Marshal(config)
	require.NoError(t, err)
	dsn := f.url
	dsn.User = url.UserPassword(f.reader, "scope-integration")
	bin := processBinary(t, "policyrecorder")
	run := func(attempt string) ([]byte, string, error) {
		cmd := exec.CommandContext(t.Context(), bin, "inspect-evidence", attempt) // #nosec G204 -- Fixed local rehearsal binary and an internally generated attempt ID.
		cmd.Env = append(os.Environ(), "RLS_PV_ENABLED=true", "BASYX_RECORDER_CONFIG="+privateFile(t, dir, "inspect.yaml", raw), "BASYX_RECORDER_INSPECTOR_DSN="+dsn.String())
		var logs bytes.Buffer
		cmd.Stderr = &logs
		stdout, err := cmd.Output()
		return stdout, logs.String(), err
	}
	stdout, logs, err := run(id)
	require.NoError(t, err, logs)
	var report struct {
		Scope, Attempt string
		ReceiptStatus  int
		Artifacts      []struct {
			Findings []evidence.Finding `json:"verifiedVersions"`
		}
	}
	require.NoError(t, json.Unmarshal(stdout, &report))
	require.Equal(t, "alpha", report.Scope)
	require.Equal(t, id, report.Attempt)
	require.Equal(t, 500, report.ReceiptStatus)
	require.Len(t, report.Artifacts, 2)
	for _, artifact := range report.Artifacts {
		require.Len(t, artifact.Findings, 1)
		require.Equal(t, "orphan-retained", artifact.Findings[0].State)
	}
	_, unknown, err := run(uuid.NewString())
	require.Error(t, err)
	require.Contains(t, unknown, "RECORDER-INSPECT-UNKNOWN")
}

func checkInspectorScope(t *testing.T, f *scopeFixture, attempt string) {
	t.Helper()
	other := f.service(t, f.old, "beta")
	var count int
	require.NoError(t, readRow(t, other, dialect.From(goqu.Func("basyx_enforcement.recorder_inspect", attempt)).Select(goqu.COUNT("*")), &count))
	require.Zero(t, count, "the other scope cannot see a real retained attempt")
	for _, role := range []string{f.reader, f.old, f.alpha, f.protected} {
		for _, table := range []string{"basyx_enforcement.recorder_receipt", "basyx_enforcement.recorder_artifact_intent"} {
			var raw bool
			require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_table_privilege", role, table, "SELECT,INSERT,UPDATE,DELETE,TRUNCATE")), &raw))
			require.False(t, raw, role+" "+table)
			require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_any_column_privilege", role, table, "SELECT,INSERT,UPDATE")), &raw))
			require.False(t, raw, role+" "+table)
		}
		var inspect bool
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("has_function_privilege", role, "basyx_enforcement.recorder_inspect(uuid)", "EXECUTE")), &inspect))
		require.Equal(t, role == f.reader || role == f.old, inspect, role)
	}
}
