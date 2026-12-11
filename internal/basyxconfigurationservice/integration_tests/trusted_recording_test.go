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
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventoutbox"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/events"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

var recorderStorageURL string

func TestTrustedRecordingTransaction(t *testing.T) {
	f := newFixture(t)
	saved := history.ActiveConfig()
	t.Cleanup(func() { history.Configure(saved); history.ClearMutationSink() })
	history.Configure(history.Config{Mode: history.ModeAudit, FullSnapshotInterval: 3})
	backend, err := sm.NewSubmodelDatabaseFromPools(f.db, f.db, nil, "off")
	require.NoError(t, err)
	const id = "urn:test:trusted:recorder"
	ctx := history.ContextWithAudit(common.ContextWithConfig(t.Context(), &common.Config{}), history.AuditContext{ActorSubject: "recorder-fixture", AuthorizationResult: "ALLOW", Operation: "patch", HTTPMethod: "PATCH"})
	model := types.NewSubmodel(id)
	name, value := "Reading", "<old>"
	property := types.NewProperty(types.DataTypeDefXSDString)
	property.SetIDShort(&name)
	property.SetValue(&value)
	model.SetSubmodelElements([]types.ISubmodelElement{property})
	require.NoError(t, backend.CreateSubmodel(ctx, model))
	initial, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	var propertyID int64
	require.NoError(t, readRow(t, f.db, dialect.From("submodel_element").Select("id").Where(goqu.C("id_short").Eq(name)), &propertyID))
	controls := &recordingControls{nextValue: "<recorded>"}
	setRecorderTestSink(t, f.db, controls)
	ref := conditional.Ref(conditional.KindSubmodel, id)
	send := recorderTestEndpoint(ctx, t, f.db, backend, controls, propertyID, id)
	validTag := conditional.ConcurrencyETag(ref, initial)
	require.Equal(t, http.StatusPreconditionFailed, send(conditional.ConcurrencyETag(ref, 0)).Code)
	require.Zero(t, controls.recordCalls)
	controls.failSink = true
	require.Equal(t, http.StatusInternalServerError, send(validTag).Code)
	require.Equal(t, 1, controls.recordCalls)
	require.Equal(t, 1, rowCount(t, f.db, "submodel_history"))
	require.Zero(t, rowCount(t, f.db, "event_outbox"))
	require.Zero(t, rowCount(t, f.db, "feed_events"))
	var stored string
	require.NoError(t, readRow(t, f.db, dialect.From("property_element").Select("value_text").Where(goqu.C("id").Eq(propertyID)), &stored))
	require.Equal(t, value, stored)
	current, _ := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.Equal(t, initial, current)
	controls.failSink = false
	evidence := &unavailableRecorderEvidence{}
	normalRecording := history.ActiveConfig()
	evidenceRecording := normalRecording
	evidenceRecording.EvidenceEnabled = true
	evidenceRecording.EvidenceProvider = history.EvidenceProviderS3
	evidenceRecording.EvidenceStore = evidence
	history.Configure(evidenceRecording)
	require.Equal(t, http.StatusPreconditionFailed, send(conditional.ConcurrencyETag(ref, 0)).Code)
	require.Zero(t, evidence.writes)
	require.Equal(t, http.StatusInternalServerError, send(validTag).Code)
	require.Greater(t, evidence.writes, 0)
	require.Zero(t, rowCount(t, f.db, "mutation_evidence_artifacts"))
	require.Equal(t, 1, rowCount(t, f.db, "submodel_history"))
	require.Zero(t, rowCount(t, f.db, "event_outbox"))
	require.Zero(t, rowCount(t, f.db, "feed_events"))
	history.Configure(normalRecording)
	response := send(validTag)
	require.Equal(t, http.StatusNoContent, response.Code, response.Body.String())
	require.Equal(t, 3, controls.recordCalls)
	current, _ = testenv.ResourceRevision(t, f.db, "submodel", id)
	require.Greater(t, current, initial)
	require.Equal(t, conditional.ConcurrencyETag(ref, current), response.Header().Get("ETag"))
	require.Equal(t, 1, rowCount(t, f.db, "event_outbox"))
	require.Equal(t, 1, rowCount(t, f.db, "feed_events"))
	verifyRecorderHistory(t, f.db, id, 2)
	t.Run("versioned Object Lock evidence", func(t *testing.T) {
		verifyVersionedObjectLock(ctx, t, f.db, controls, id, response.Header().Get("ETag"), send)
	})
}

type recordingControls struct {
	failSink         bool
	failBeforeCommit bool
	nextValue        string
	recordCalls      int
}

func setRecorderTestSink(t *testing.T, db *sql.DB, controls *recordingControls) {
	t.Helper()
	feedConfig := eventfeed.DefaultConfig()
	feedConfig.Enabled = true
	feed, err := eventfeed.NewModule(db, feedConfig)
	require.NoError(t, err)
	outbox := eventoutbox.NewRepository(db)
	build := events.NewBuilder(events.Config{SourceBaseURL: feedConfig.SourceBaseURL, SchemaBaseURL: feedConfig.SchemaBaseURL})
	history.SetMutationSink(events.NewMutationSink(build, func(ctx context.Context, tx *sql.Tx, mutation events.Mutation, event events.FeedEvent) error {
		if err := feed.Service.WriteTx(ctx, tx, event); err != nil {
			return err
		}
		if err := outbox.Enqueue(ctx, tx, "fixture", mutation.Table+":"+mutation.Identifier, event, json.RawMessage(`{}`)); err != nil {
			return err
		}
		if controls.failSink {
			return errors.New("TEST-RECORDER-SINK simulated event sink failure")
		}
		return nil
	}))
}

func recorderTestEndpoint(ctx context.Context, t *testing.T, db *sql.DB, backend *sm.SubmodelDatabase, controls *recordingControls, propertyID int64, id string) func(string) *httptest.ResponseRecorder {
	t.Helper()
	ref := conditional.Ref(conditional.KindSubmodel, id)
	cfg := &common.Config{}
	cfg.Server.ConditionalRequests.RequireIfMatch = true
	router := chi.NewRouter()
	pathPattern := "/submodels/{submodelIdentifier}/submodel-elements/{idShortPath}/$value"
	guard := common.NewConditionalGuard(cfg)
	router.Method(http.MethodPatch, pathPattern, guard.Wrap(pathPattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tx, err := db.BeginTx(r.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		record, err := backend.PreparePropertyRecording(r.Context(), tx, id, "Reading")
		require.NoError(t, err)
		prior, current := stageRecorderFixtureMutation(t, tx, propertyID, id, controls.nextValue)
		err = conditional.CommitRecordedUpdate(r.Context(), tx, ref, prior, current, func() error {
			controls.recordCalls++
			if err := record(); err != nil {
				return err
			}
			if controls.failBeforeCommit {
				return errors.New("TEST-RECORDER-COMMIT simulated precommit failure")
			}
			return nil
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	return func(tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/submodels/"+common.EncodeString(id)+"/submodel-elements/Reading/$value", nil)
		r.Header.Set("If-Match", tag)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
}

func verifyVersionedObjectLock(ctx context.Context, t *testing.T, db *sql.DB, controls *recordingControls, id, tag string, send func(string) *httptest.ResponseRecorder) {
	t.Helper()
	ref := conditional.Ref(conditional.KindSubmodel, id)
	if recorderStorageURL == "" {
		t.Skip("set BASYX_RECORDER_IT_S3_ENDPOINT when using a native database to include versioned Object Lock checks")
	}
	store, client, bucket := newRecorderObjectStore(t)
	checkDefaultLegalHoldProfile(t, store)
	evidenceRecording := history.ActiveConfig()
	evidenceRecording.EvidenceEnabled = true
	evidenceRecording.EvidenceProvider = history.EvidenceProviderS3
	evidenceRecording.EvidenceStore = &recorderHeldEvidence{store}
	history.Configure(evidenceRecording)

	controls.nextValue = "<retained>"
	result := send(tag)
	require.Equal(t, http.StatusNoContent, result.Code, result.Body.String())
	var sequence int64
	var head string
	require.NoError(t, readRow(t, db, dialect.From(history.TableMutationEvidenceState).Select("last_sequence", "last_event_hash").Where(goqu.C("identifier").Eq(id)), &sequence, &head))
	report, err := history.VerifyMutationEvidenceRange(ctx, db, store, history.TableSubmodel, id, 1, sequence, head)
	require.NoError(t, err)
	require.True(t, report.Valid, "%+v", report.Findings)
	before := countRetainedVersions(t, client, bucket)
	require.Positive(t, before)
	controls.nextValue = "<orphan candidate>"
	controls.failBeforeCommit = true
	require.Equal(t, http.StatusInternalServerError, send(result.Header().Get("ETag")).Code)
	require.Greater(t, countRetainedVersions(t, client, bucket), before)
	committed, exists := testenv.ResourceRevision(t, db, "submodel", id)
	require.True(t, exists)
	require.Equal(t, conditional.ConcurrencyETag(ref, committed), result.Header().Get("ETag"))
	require.EqualValues(t, sequence, rowCount(t, db, "mutation_evidence_artifacts"))
	require.Equal(t, 2, rowCount(t, db, "event_outbox"))
	require.Equal(t, 2, rowCount(t, db, "feed_events"))
	require.Equal(t, 3, rowCount(t, db, "submodel_history"))
}

func stageRecorderFixtureMutation(t *testing.T, tx *sql.Tx, propertyID int64, identifier, value string) (int64, int64) {
	t.Helper()
	row := dialect.Update("property_element").Set(goqu.Record{"value_text": value}).Where(goqu.C("id").Eq(propertyID))
	q, args, err := row.Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	target := goqu.Ex{"kind": "submodel", "identifier": identifier}
	q, args, err = dialect.From("resource_revision").Select("revision").Where(target).Prepared(true).ToSQL()
	require.NoError(t, err)
	var prior, current int64
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&prior))
	q, args, err = dialect.Update("resource_revision").Set(goqu.Record{"revision": goqu.Func("nextval", "basyx_resource_revision_seq")}).Where(target).Returning("revision").Prepared(true).ToSQL()
	require.NoError(t, err)
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&current))
	return prior, current
}

func verifyRecorderHistory(t *testing.T, db *sql.DB, id string, count int) {
	t.Helper()
	var first, last int64
	require.NoError(t, readRow(t, db, dialect.From(history.TableSubmodel).Select(goqu.MIN("history_id"), goqu.MAX("history_id")).Where(goqu.C("identifier").Eq(id)), &first, &last))
	report, err := history.VerifyHistoryRange(t.Context(), db, history.VerifyHistoryRangeOptions{HistoryTable: history.TableSubmodel, Identifier: id, FirstHistoryID: first, LastHistoryID: last, SkipEventArtifacts: true})
	require.NoError(t, err)
	require.True(t, report.Valid, "%+v", report.Findings)
	require.EqualValues(t, count, report.RowCount)
}

type unavailableRecorderEvidence struct {
	writes int
}

func (s *unavailableRecorderEvidence) PutArtifact(context.Context, history.EvidenceArtifact) (*history.EvidenceReceipt, error) {
	s.writes++
	return nil, errors.New("TEST-RECORDER-EVIDENCE simulated storage failure")
}

func (*unavailableRecorderEvidence) GetArtifact(context.Context, history.EvidenceReference) (*history.EvidenceObject, error) {
	return nil, errors.New("TEST-RECORDER-EVIDENCE no evidence stored")
}

func (*unavailableRecorderEvidence) VerifyArtifact(context.Context, history.EvidenceReference, string) (*history.EvidenceReceipt, error) {
	return nil, errors.New("TEST-RECORDER-EVIDENCE no evidence stored")
}

func newRecorderObjectStore(t *testing.T) (*history.S3EvidenceStore, *s3.Client, string) {
	t.Helper()
	const key = "recorder-fixture"
	const secret = "recorder-fixture-secret"
	const region = "us-east-1"
	bucket := "recorder-" + uuid.NewString()
	cfg, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion(region), awsconfig.WithBaseEndpoint(recorderStorageURL),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(key, secret, "")))
	require.NoError(t, err)
	client := s3.NewFromConfig(cfg, func(options *s3.Options) { options.UsePathStyle = true })
	_, err = client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(bucket), ObjectLockEnabledForBucket: aws.Bool(true)})
	require.NoError(t, err)
	store, err := history.NewS3EvidenceStore(t.Context(), history.S3EvidenceStoreConfig{Bucket: bucket, Region: region, Endpoint: recorderStorageURL, AccessKeyID: key, SecretAccessKey: secret, UsePathStyle: true, RetentionMode: "compliance", RetentionDays: 1})
	require.NoError(t, err)
	return store, client, bucket
}

func countRetainedVersions(t *testing.T, client *s3.Client, bucket string) int {
	t.Helper()
	list, err := client.ListObjectVersions(t.Context(), &s3.ListObjectVersionsInput{Bucket: aws.String(bucket)})
	require.NoError(t, err)
	require.False(t, aws.ToBool(list.IsTruncated))
	return len(list.Versions)
}

type recorderHeldEvidence struct{ *history.S3EvidenceStore }

func (store *recorderHeldEvidence) PutArtifact(ctx context.Context, artifact history.EvidenceArtifact) (*history.EvidenceReceipt, error) {
	artifact.LegalHold = true
	return store.S3EvidenceStore.PutArtifact(ctx, artifact)
}

func checkDefaultLegalHoldProfile(t *testing.T, store *history.S3EvidenceStore) {
	t.Helper()
	artifact := history.EvidenceArtifact{ArtifactType: "recorder-default-hold-check", ObjectKey: "fixture/default-hold.json", ContentType: "application/json", Data: []byte(`{"profile":"default"}`)}
	receipt, err := store.PutArtifact(t.Context(), artifact)
	require.NoError(t, err)
	require.False(t, receipt.LegalHold)
	_, err = store.VerifyArtifact(t.Context(), receipt.Reference, receipt.SHA256)
	require.NoError(t, err)
	err = store.VerifyArtifactRetention(t.Context(), receipt.Reference, *receipt)
	require.ErrorContains(t, err, "HISTORY-EVIDENCE-S3-GETLEGALHOLD")
	require.ErrorContains(t, err, "NoSuchObjectLockConfiguration")
	t.Log("Default MinIO profile remains blocked because the omitted legal-hold state cannot be verified")
}
