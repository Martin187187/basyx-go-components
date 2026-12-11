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

// Package evidence journals private recorder storage intents and inspects retained provider versions.
package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
)

const attemptTag = "basyx-recorder-attempt"
const intentTag = "basyx-recorder-intent"

// Expected describes one immutable object before its provider is called.
type Expected struct {
	Bucket    string    `json:"bucket"`
	Key       string    `json:"key"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Retention string    `json:"retention"`
	Until     time.Time `json:"until"`
	Hold      bool      `json:"hold"`
}

// Provider supplies the exact S3 location and retention that the write will use.
type Provider interface {
	history.EvidenceStore
	PlanArtifact(history.EvidenceArtifact) (*history.EvidenceReceipt, error)
}

// Journal owns a per-attempt evidence lease. Begin must open a fresh transaction
// bound to the same attested scope, caller, resource, input and attempt.
type Journal struct {
	Provider       Provider
	Begin          func(context.Context) (*sql.Tx, error)
	Attempt, Lease string
}

// PutArtifact commits intent before external I/O and records the exact returned version before acknowledging it.
func (j *Journal) PutArtifact(ctx context.Context, artifact history.EvidenceArtifact) (*history.EvidenceReceipt, error) {
	if j.Provider == nil || j.Begin == nil || j.Attempt == "" || j.Lease == "" {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-CONFIG bound evidence attempt required")
	}
	if len(artifact.Data) > 8<<20 {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-BUDGET bounded artifact required")
	}
	planned, err := j.Provider.PlanArtifact(artifact)
	if err != nil {
		return nil, err
	}
	if planned.RetainUntil == nil {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-RETENTION retention deadline required")
	}
	want := Expected{Bucket: planned.Reference.Bucket, Key: planned.Reference.ObjectKey, SHA256: planned.SHA256, Size: planned.SizeBytes,
		Retention: strings.ToLower(planned.RetentionMode), Until: *planned.RetainUntil, Hold: planned.LegalHold}
	raw, err := json.Marshal(want)
	if err != nil {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-PLAN: %w", err)
	}
	var token string
	if err = j.step(ctx, &token, "basyx_enforcement.recorder_artifact_start", j.Lease, string(raw)); err != nil {
		return nil, err
	}
	artifact.RetainUntil, artifact.RetentionMode, artifact.LegalHold = want.Until, want.Retention, want.Hold
	artifact.Metadata = maps.Clone(artifact.Metadata)
	if artifact.Metadata == nil {
		artifact.Metadata = make(map[string]string)
	}
	artifact.Metadata[attemptTag], artifact.Metadata[intentTag] = j.Attempt, token
	saved, err := j.Provider.PutArtifact(ctx, artifact)
	if err != nil {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-UNCONFIRMED inspect the durable object intent: %w", err)
	}
	if saved == nil || saved.SHA256 != want.SHA256 || saved.SizeBytes != want.Size || saved.Reference.Bucket != want.Bucket || saved.Reference.ObjectKey != want.Key || saved.Reference.VersionID == "" {
		return nil, fmt.Errorf("RECORDER-EVIDENCE-RECEIPT provider response differs from its durable intent")
	}
	if err = j.step(ctx, nil, "basyx_enforcement.recorder_artifact_stored", j.Lease, token, saved.Reference.VersionID); err != nil {
		return nil, err
	}
	return saved, nil
}

func (j *Journal) step(ctx context.Context, target *string, fn string, fields ...any) error {
	tx, err := j.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect("postgres").Select(goqu.Func(fn, fields...)).Prepared(true).ToSQL()
	if err == nil {
		if target != nil {
			err = tx.QueryRowContext(ctx, query, args...).Scan(target)
		} else {
			_, err = tx.ExecContext(ctx, query, args...)
		}
	}
	if err != nil {
		return fmt.Errorf("RECORDER-EVIDENCE-JOURNAL: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("RECORDER-EVIDENCE-UNCERTAIN inspect the durable intent before retry: %w", err)
	}
	return nil
}

// GetArtifact reads an immutable evidence object using the existing provider.
func (j *Journal) GetArtifact(ctx context.Context, ref history.EvidenceReference) (*history.EvidenceObject, error) {
	return j.Provider.GetArtifact(ctx, ref)
}

// VerifyArtifact verifies a stored version by hash using the existing provider.
func (j *Journal) VerifyArtifact(ctx context.Context, ref history.EvidenceReference, digest string) (*history.EvidenceReceipt, error) {
	return j.Provider.VerifyArtifact(ctx, ref, digest)
}
