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

package persistence

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	recorderclient "github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/client"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/protocol"
	sme "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	"github.com/go-chi/chi/v5"
)

// OpenProtectedOperations opens the dedicated payload pools and returns their shared cleanup.
func (s *SubmodelDatabase) OpenProtectedOperations(ctx context.Context, cfg *common.Config, service string) (func(), error) {
	remote, err := recorderclient.Open(ctx, cfg, service)
	if err != nil {
		return nil, err
	}
	s.recorder = remote
	reader, err := dbpolicy.OpenReader(ctx, cfg, service)
	if err != nil {
		return nil, err
	}
	writer, err := dbpolicy.OpenWriter(ctx, cfg, service)
	closePools := func() {
		if remote != nil {
			remote.Close()
		}
		if reader != nil {
			_ = reader.Close()
		}
		if writer != nil {
			_ = writer.Close()
		}
	}
	if err == nil && writer != nil {
		err = s.SetProtectedWriter(writer, cfg)
	}
	if err != nil {
		closePools()
		return nil, err
	}
	s.SetProtectedReader(reader)
	return closePools, nil
}

// PointReadAdmission supplies relationship admission only when this backend uses the restricted reader.
func (s *SubmodelDatabase) PointReadAdmission() func(context.Context, string, string) (bool, error) {
	if s.protectedReader == nil {
		return nil
	}
	return func(ctx context.Context, id, path string) (bool, error) {
		return s.protectedReader.HasPointReadGrant(ctx, s.db, id, path)
	}
}

// SetProtectedWriter selects the restricted mutation operations for supported deployments.
func (s *SubmodelDatabase) SetProtectedWriter(writer *dbpolicy.Writer, cfg *common.Config) error {
	if writer == nil || cfg == nil || !cfg.PolicyEnforcementEnabled {
		return fmt.Errorf("SMREPO-PROTECTEDPATCH-CONFIG a configured protected writer and enabled enforcement are required")
	}
	if cfg.General.SubmodelRegistryIntegration {
		return fmt.Errorf("SMREPO-PROTECTEDCREATE-REGISTRYSYNC the protected writer requires a qualified transactional descriptor synchronizer")
	}
	if ProtectedWriterNeedsRecorder(cfg) {
		return fmt.Errorf("SMREPO-PROTECTEDPATCH-RECORDING this protected writer requires a transaction-scoped recorder for the configured history, evidence or event sink")
	}
	s.protectedWriter = writer
	return nil
}

// ProtectedWriterNeedsRecorder reports whether the configured sinks require a scoped recorder.
func ProtectedWriterNeedsRecorder(cfg *common.Config) bool {
	return history.MutationRecordingEnabled() || cfg.History.Mode != "" && cfg.History.Mode != history.ModeOff || cfg.History.Evidence.Enabled ||
		cfg.Eventing.Feed.Enabled || cfg.Eventing.TransportsEnabled()
}

func (s *SubmodelDatabase) patchProtectedProperty(ctx context.Context, identifier, path string, raw json.RawMessage) error {
	if history.MutationRecordingEnabled() {
		return fmt.Errorf("SMREPO-PROTECTEDPATCH-RECORDING a transaction-scoped recorder is required by the active history or event sink")
	}
	for attempt := 0; ; attempt++ {
		err := s.commitProtectedProperty(ctx, identifier, path, raw)
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return err
		}
	}
}

func (s *SubmodelDatabase) commitProtectedProperty(ctx context.Context, identifier, path string, raw json.RawMessage) error {
	tx, err := s.protectedWriter.BeginPropertyUpdate(ctx, identifier, path, raw)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	revision, err := sme.PatchProtectedPropertyValue(ctx, tx, identifier, path, raw)
	if err != nil {
		return dbpolicy.MapLinkedPropertyPointError(err, path, raw)
	}
	ref := conditional.Ref(conditional.KindSubmodel, identifier)
	if !revision.Accepted {
		return conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(ref, revision.Previous), "\""))
	}
	return conditional.CommitProtectedUpdate(ctx, tx, ref, revision.Previous, revision.Current)
}

// PropertyPointUpdateAdmission supplies the scoped check for a scalar Property PATCH.
func (s *SubmodelDatabase) PropertyPointUpdateAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasPropertyPointUpdateGrant
}

// ValueUpdateAdmission supplies the scoped Submodel update check for the guarded route.
func (s *SubmodelDatabase) ValueUpdateAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasSubmodelValueUpdateGrant
}

// ElementMetadataUpdateAdmission supplies the scoped check for an addressed metadata PATCH.
func (s *SubmodelDatabase) ElementMetadataUpdateAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasPropertyMetadataUpdateGrant
}

// PatchProtectedElementMetadata updates the exact signed direct or linked Property.
func (s *SubmodelDatabase) PatchProtectedElementMetadata(ctx context.Context, shell, identifier, element string, patch map[string]any) error {
	if s.protectedWriter == nil || history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("SMREPO-PATCHSMEMETA-RECORDING a qualified protected metadata writer is required")
	}
	return s.protectedWriter.PatchPropertyMetadata(ctx, shell, identifier, element, patch, string(gen.NormalizeVerificationMode(s.verificationMode)))
}

// ElementDeleteAdmission supplies the scoped check for an addressed element DELETE.
func (s *SubmodelDatabase) ElementDeleteAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasSubmodelElementDeleteGrant
}

// DeleteProtectedElement removes the signed direct or linked subtree with its relationship state.
func (s *SubmodelDatabase) DeleteProtectedElement(ctx context.Context, shell, identifier, element string) error {
	if s.protectedWriter == nil || history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("SMREPO-DELSMEBPATH-RECORDING a qualified protected element DELETE writer is required")
	}
	return s.protectedWriter.DeleteSubmodelElement(ctx, shell, identifier, element)
}

// LinkedSubmodelDeleteAdmission supplies the same writer's signed admission for linked DELETE.
func (s *SubmodelDatabase) LinkedSubmodelDeleteAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasLinkedSubmodelDeleteGrant
}

// DeleteProtectedLinkedSubmodel removes the authorized membership and target atomically.
func (s *SubmodelDatabase) DeleteProtectedLinkedSubmodel(ctx context.Context, shell, target string) error {
	if s.protectedWriter == nil || history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("AASREPO-DELSMBYID-RECORDING a qualified writer and recorder profile are required")
	}
	return s.protectedWriter.DeleteLinkedSubmodel(ctx, shell, target)
}

// MetadataUpdateAdmission supplies the scoped metadata update check.
func (s *SubmodelDatabase) MetadataUpdateAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasSubmodelMetadataUpdateGrant
}

// PatchProtectedSubmodelMetadata applies the signed scalar PATCH in PostgreSQL.
func (s *SubmodelDatabase) PatchProtectedSubmodelMetadata(ctx context.Context, id string, patch map[string]any) error {
	if s.protectedWriter == nil || history.MutationRecordingEnabled() ||
		gen.NormalizeVerificationMode(s.verificationMode) == gen.VerificationModeStrict {
		return common.NewErrServiceUnavailable("SMREPO-SMMETAPATCH-PROFILE unqualified metadata write configuration")
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return common.NewErrBadRequest("SMREPO-SMMETAPATCH-JSON invalid metadata")
	}
	return s.protectedWriter.PatchSubmodelDocument(ctx, id, string(raw))
}

// UsesProtectedWriter reports whether mutations use the restricted database login.
func (s *SubmodelDatabase) UsesProtectedWriter() bool {
	return s.protectedWriter != nil
}

func (s *SubmodelDatabase) patchProtectedSubmodelValues(ctx context.Context, id string, values map[string]json.RawMessage) error {
	if history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("SMREPO-SMVALUEPATCH-RECORDING a qualified recorder is required")
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return common.NewErrBadRequest("SMREPO-SMVALUEPATCH-JSON invalid named values")
	}
	return s.protectedWriter.PatchSubmodelValues(ctx, id, string(raw))
}

// PreparePropertyRecording captures the trusted pre-mutation state. The returned function must be called
// after updating the Property and evaluating HTTP preconditions, on the same transaction.
func (s *SubmodelDatabase) PreparePropertyRecording(ctx context.Context, tx *sql.Tx, identifier, path string) (func() error, error) {
	if tx == nil || identifier == "" || path == "" {
		return nil, fmt.Errorf("SMREPO-RECORDER-TARGET a transaction, Submodel identifier and Property path are required")
	}
	previous, err := s.loadSubmodelHistorySnapshotBeforeMutationTx(ctx, tx, identifier)
	if err != nil {
		return nil, err
	}
	return func() error {
		return s.appendChangedSubmodelElementHistoryTx(ctx, tx, identifier, previous, submodelElementRootMutation{previousPath: path, currentPath: path})
	}, nil
}

// SerializationAdmission preserves scoped relationship admission for the standalone 501 route.
func (s *SubmodelDatabase) SerializationAdmission() func(context.Context) (bool, error) {
	if !s.strictControl || s.protectedReader == nil {
		return nil
	}
	return s.protectedReader.SerializationAdmission(s.db)
}

// MountRetainedEventFeed installs the opt-in scoped archive routes.
func (s *SubmodelDatabase) MountRetainedEventFeed(cfg *common.Config, r chi.Router) error {
	return dbpolicy.MountRetainedEventFeed(cfg, r, s.db, s.protectedReader, eventfeed.RetainedSubmodelReads)
}

// ProtectedRoute supplies the private recorder credentials only to the exact normal PATCH route.
func (s *SubmodelDatabase) ProtectedRoute(method, pattern string, handler http.Handler) http.Handler {
	if s.strictControl && method == http.MethodGet && pattern == dbpolicy.DescriptionPath {
		return s.protectedReader.GuardDescription(s.db, handler)
	}
	if s.strictControl && method == http.MethodGet && pattern == dbpolicy.SerializationPath {
		return s.protectedReader.GuardSerializationStub(s.db, handler)
	}
	if method == http.MethodPost && pattern == common.VerificationPath {
		return s.protectedReader.GuardVerification(s.db, handler)
	}
	if s.strictControl && !s.strictOperation(method, pattern) {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "SMREPO-ENFORCEMENT-ROUTE operation is unqualified", http.StatusServiceUnavailable)
		})
	}
	if s.recorder != nil && method == http.MethodPatch && pattern == protocol.ValueRoute {
		return s.recorder.Capture(handler)
	}
	return handler
}

func (s *SubmodelDatabase) strictOperation(method, pattern string) bool {
	if s.UsesProtectedWriter() && auth.IsProtectedAsyncOperation(method, pattern, false) {
		return true
	}
	switch method {
	case http.MethodGet:
		return s.protectedReader != nil && (auth.IsProtectedSubmodelRead(pattern) || auth.IsProtectedSubmodelSigned(pattern) ||
			auth.IsProtectedSubmodelPage(pattern) || pattern == auth.SubmodelRecentChangesPattern || pattern == auth.SubmodelHistoryPattern)
	case http.MethodPost:
		if s.protectedReader != nil && (pattern == "/query/submodels" || auth.IsProtectedInvoke(pattern, false)) {
			return true
		}
	case http.MethodPatch:
		if s.recorder != nil && pattern == protocol.ValueRoute {
			return true
		}
	}
	return s.protectedWriter != nil && auth.IsProtectedSubmodelWrite(method, pattern)
}

// ProtectedDelegatedOperationJobs binds the async store only when the scoped writer is available.
func (s *SubmodelDatabase) ProtectedDelegatedOperationJobs(ctx context.Context, ttl time.Duration, capacity int) (*asyncjob.Manager, error) {
	if s.protectedWriter == nil || s.protectedReader == nil {
		return nil, nil
	}
	return s.protectedWriter.NewDelegatedOperationJobManager(ctx, ttl, capacity)
}

// OperationDispatchAdmission checks scoped EXECUTE permission for a signed synchronous operation.
func (s *SubmodelDatabase) OperationDispatchAdmission() func(context.Context) (bool, error) {
	if s.protectedReader == nil {
		return nil
	}
	return func(ctx context.Context) (bool, error) {
		return s.protectedReader.HasOperationDispatchGrant(ctx, s.db)
	}
}

// ReadProtectedOperationDispatch obtains the operation configuration and its owning revision.
func (s *SubmodelDatabase) ReadProtectedOperationDispatch(ctx context.Context, identifier, path string) (json.RawMessage, int64, error) {
	return s.protectedReader.ReadOperationDispatch(ctx, s.db, identifier, path)
}

// SetStrictControl restricts this process to operations using its dedicated payload bindings.
func (s *SubmodelDatabase) SetStrictControl(strict bool) { s.strictControl = strict }
