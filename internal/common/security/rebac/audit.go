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
// Author: Aaron Zielstorff ( Fraunhofer IESE )

package rebac

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

const (
	auditTable = "rebac_audit_event"
	// auditChainVersion versions the hashed content of audit events.
	auditChainVersion = "basyx-rebac-audit-v1"
	// auditArtifactType marks audit events archived as WORM evidence.
	auditArtifactType = "rebac_audit_event"
	systemActor       = "system"
	// auditSystemObject is the object of events concerning all ReBAC state.
	auditSystemObject = "rebac"
	defaultAuditPage  = 100
	maxAuditPage      = 1000
	// defaultAuditVerifyRange and maxAuditVerifyRange bound the events one
	// verification request checks; clients continue from the returned head.
	defaultAuditVerifyRange = 1000
	maxAuditVerifyRange     = 10000
)

// Audit event types.
const (
	AuditGrantsChanged      = "grants_changed"
	AuditInvitationCreated  = "invitation_created"
	AuditInvitationRevoked  = "invitation_revoked"
	AuditInvitationRedeemed = "invitation_redeemed"
	AuditInheritanceChanged = "inheritance_changed"
	AuditReconciled         = "reconciled"
)

// AuditEvent is one entry of the append-only, hash-chained audit trail of
// access changes. Hash covers the event and the hash of its predecessor.
type AuditEvent struct {
	ID           int64           `json:"id"`
	OccurredAt   time.Time       `json:"occurredAt"`
	Type         string          `json:"type"`
	Actor        string          `json:"actor"`
	Object       string          `json:"object"`
	Details      json.RawMessage `json:"details"`
	PreviousHash string          `json:"previousHash,omitempty"`
	Hash         string          `json:"hash"`
	Evidence     json.RawMessage `json:"evidence,omitempty"`
	// Resource identifies the object for readers while it still exists. It
	// is resolved when listing and is not part of the hashed content.
	Resource *AuditResource `json:"resource,omitempty"`
}

// AuditResource is the public identity of an audited object: a resource
// identifier, a Submodel identifier with an idShort path, or a repository
// family.
type AuditResource struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	IDShortPath string `json:"idShortPath,omitempty"`
}

// hashedContent returns the canonical content the event hash covers.
func (e AuditEvent) hashedContent() (map[string]any, error) {
	var details any
	if err := json.Unmarshal(e.Details, &details); err != nil {
		return nil, fmt.Errorf("REBAC-AUDIT-DETAILS: %w", err)
	}
	return map[string]any{
		"version": auditChainVersion, "id": e.ID, "occurredAt": e.OccurredAt.UTC().Format(time.RFC3339Nano),
		"type": e.Type, "actor": e.Actor, "object": e.Object, "details": details, "previousHash": e.PreviousHash,
	}, nil
}

func (e AuditEvent) computeHash() (string, error) {
	content, err := e.hashedContent()
	if err != nil {
		return "", err
	}
	return common.CanonicalJSONHash(content)
}

// evidenceDocument is the archived form of an event: its content and hash.
func (e AuditEvent) evidenceDocument() ([]byte, error) {
	content, err := e.hashedContent()
	if err != nil {
		return nil, err
	}
	content["hash"] = e.Hash
	return common.CanonicalJSON(content)
}

// audit appends an event to the audit trail in tx. Writers are serialized,
// so the chain has no forks. With history evidence enabled the event is
// archived in the WORM store before the transaction commits.
func (c *Coordinator) audit(ctx context.Context, tx *sql.Tx, eventType string, object string, details any) error {
	detailsJSON, err := common.CanonicalJSON(details)
	if err != nil {
		return fmt.Errorf("REBAC-AUDIT-CANONICAL: %w", err)
	}
	event := AuditEvent{Type: eventType, Actor: c.actor(ctx), Object: object, Details: detailsJSON, OccurredAt: time.Now().UTC().Truncate(time.Microsecond)}
	if err = lockAuditChain(ctx, tx); err != nil {
		return err
	}
	if event.ID, event.PreviousHash, err = nextAuditPosition(ctx, tx); err != nil {
		return err
	}
	if event.Hash, err = event.computeHash(); err != nil {
		return err
	}
	if event.Evidence, err = archiveAuditEvent(ctx, event); err != nil {
		return err
	}
	if err = insertAuditEvent(ctx, tx, event); err != nil {
		return err
	}
	c.countChange(ctx, eventType)
	return nil
}

// finishPendingAudit archives the database-produced event before completing its originating transaction.
func (c *Coordinator) finishPendingAudit(ctx context.Context, tx *sql.Tx) (bool, error) {
	var raw []byte
	_, err := queryRowDataset(ctx, tx, "REBAC-SCOPED-AUDIT", dialect.Select(goqu.Func("basyx_enforcement.scoped_audit_event")), &raw)
	if err != nil || len(raw) == 0 {
		return false, err
	}
	var event AuditEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		return false, fmt.Errorf("REBAC-SCOPED-DECODE: %w", err)
	}
	return true, c.completeScopedEvent(ctx, tx, event)
}

func (c *Coordinator) completeScopedEvent(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	err := CompleteScopedAudit(ctx, tx, event)
	if err == nil {
		c.countChange(ctx, event.Type)
	}
	return err
}

// CompleteScopedAudit verifies and archives a database-produced event before its grant or administrator change can commit.
func CompleteScopedAudit(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	hash, err := event.computeHash()
	if err != nil || hash != event.Hash {
		return fmt.Errorf("REBAC-SCOPED-AUDITHASH database event cannot be verified")
	}
	receipt, err := archiveAuditEvent(ctx, event)
	if err != nil {
		return err
	}
	_, err = execSelect(ctx, tx, "REBAC-SCOPED-COMPLETE", dialect.Select(goqu.Func("basyx_enforcement.complete_scoped_audit", goqu.Cast(goqu.V(nullableReceipt(receipt)), "jsonb"))).Prepared(true))
	return err
}

func nullableReceipt(receipt json.RawMessage) any {
	if len(receipt) == 0 {
		return nil
	}
	return string(receipt)
}

// auditTarget appends an event of a management target. Element events carry
// their idShort path, which the object key only contains as a digest.
func (c *Coordinator) auditTarget(ctx context.Context, tx *sql.Tx, eventType string, target accessTarget, details map[string]any) error {
	if target.elementPath != "" {
		details["idShortPath"] = target.elementPath
	}
	return c.audit(ctx, tx, eventType, target.objectKey(), details)
}

func (c *Coordinator) actor(ctx context.Context) string {
	if principal, ok := PrincipalFromClaims(auth.ClaimsFromContext(ctx), c.claims); ok && auth.IsAuthenticated(ctx) {
		return principal.UserKey()
	}
	return systemActor
}

func lockAuditChain(ctx context.Context, tx *sql.Tx) error {
	// Resolve the same audit table used by nextAuditPosition through the
	// authenticated connection's search path, including legacy public tables.
	scope := goqu.S("pg_catalog").Table("pg_namespace").As("ns")
	relation := goqu.S("pg_catalog").Table("pg_class").As("relation")
	namespace := goqu.I("ns.nspname")
	key := dialect.From(relation).
		Join(scope, goqu.On(goqu.I("relation.relnamespace").Eq(goqu.I("ns.oid")))).
		Select(goqu.Func("concat", "basyx:rebac:audit:", namespace)).
		Where(goqu.I("relation.oid").Eq(goqu.Func("to_regclass", auditTable)),
			goqu.L("? ~ ?", namespace, "^basyx_rebac_[0-9a-f]{48}$"))
	ds := dialect.Select(goqu.Func("pg_advisory_xact_lock", goqu.Func("hashtextextended", goqu.Func("coalesce", key, auditTable), int64(0))))
	_, err := execSelect(ctx, tx, "REBAC-AUDIT-LOCK", ds)
	return err
}

// nextAuditPosition reserves the event id and returns the current head hash.
func nextAuditPosition(ctx context.Context, tx *sql.Tx) (int64, string, error) {
	head := dialect.From(auditTable).Select(goqu.C("event_hash")).Order(goqu.C("id").Desc()).Limit(1)
	ds := dialect.Select(
		goqu.Func("nextval", goqu.Func("pg_get_serial_sequence", auditTable, "id")),
		goqu.Func("COALESCE", head, auditOrigin().Select(goqu.C("event_hash")), ""),
	).Prepared(true)
	var id int64
	var previous string
	_, err := queryRowDataset(ctx, tx, "REBAC-AUDIT-POSITION", ds, &id, &previous)
	return id, previous, err
}

func auditOrigin() *goqu.SelectDataset {
	return dialect.From(goqu.Func("basyx_enforcement.audit_origin"))
}

func insertAuditEvent(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	record := goqu.Record{
		"id": event.ID, "occurred_at": event.OccurredAt, "event_type": event.Type, "actor_key": event.Actor,
		"object_key": event.Object, "details": string(event.Details), "event_hash": event.Hash,
	}
	if event.PreviousHash != "" {
		record["previous_hash"] = event.PreviousHash
	}
	if len(event.Evidence) > 0 {
		record["evidence_receipt"] = string(event.Evidence)
	}
	_, err := execDataset(ctx, tx, "REBAC-AUDIT-INSERT", dialect.Insert(auditTable).Rows(record).Prepared(true))
	return err
}

// archiveAuditEvent stores the event in the history evidence store and
// returns the receipt, or nil when evidence is disabled.
func archiveAuditEvent(ctx context.Context, event AuditEvent) (json.RawMessage, error) {
	cfg := history.ActiveConfig()
	if !cfg.EvidenceEnabled {
		return nil, nil
	}
	if cfg.EvidenceStore == nil {
		return nil, fmt.Errorf("REBAC-AUDIT-EVIDENCESTORE evidence store is not initialized")
	}
	document, err := event.evidenceDocument()
	if err != nil {
		return nil, err
	}
	writeCtx, cancel := context.WithTimeout(ctx, cfg.EvidenceWriteTimeout)
	defer cancel()
	receipt, err := cfg.EvidenceStore.PutArtifact(writeCtx, history.EvidenceArtifact{
		ArtifactType: auditArtifactType,
		ObjectKey:    auditObjectKey(event),
		ContentType:  "application/json",
		Data:         document,
		Metadata:     map[string]string{"artifact_type": auditArtifactType, "event_id": strconv.FormatInt(event.ID, 10), "event_hash": event.Hash},
	})
	if err != nil || receipt == nil {
		return nil, common.NewErrServiceUnavailable(fmt.Sprintf("REBAC-AUDIT-EVIDENCEPUT audit evidence could not be stored: %v", err))
	}
	receiptJSON, err := common.CanonicalJSON(receipt)
	if err != nil {
		return nil, fmt.Errorf("REBAC-AUDIT-RECEIPT: %w", err)
	}
	return receiptJSON, nil
}

func auditObjectKey(event AuditEvent) string {
	return path.Join("rebac-audit", fmt.Sprintf("%020d-%s.json", event.ID, event.Hash))
}

func execSelect(ctx context.Context, q Queryer, code string, ds *goqu.SelectDataset) (bool, error) {
	var ignored any
	return queryRowDataset(ctx, q, code, ds, &ignored)
}

// AuditQuery selects one page of the audit trail. Pages run from the newest
// event backwards and continue before BeforeID, or, with Ascending, forwards
// after AfterID. Object and Actor restrict the page to one object or actor
// key.
type AuditQuery struct {
	Ascending bool
	AfterID   int64
	BeforeID  int64
	Object    string
	Actor     string
	Limit     uint
}

// AuditPage is one page of audit events and whether more events follow.
type AuditPage struct {
	Events  []AuditEvent `json:"events"`
	HasMore bool         `json:"hasMore"`
}

// ListAuditEvents returns one page of the audit trail. Every filter and
// direction is served by an index on (key, id), so pages stay cheap on long
// trails.
func ListAuditEvents(ctx context.Context, q Queryer, query AuditQuery) (AuditPage, error) {
	ds := auditEventsQuery().Limit(query.Limit + 1)
	if query.Object != "" {
		ds = ds.Where(goqu.C("object_key").Eq(query.Object))
	}
	if query.Actor != "" {
		ds = ds.Where(goqu.C("actor_key").Eq(query.Actor))
	}
	switch {
	case query.Ascending:
		ds = ds.Where(goqu.C("id").Gt(query.AfterID)).Order(goqu.C("id").Asc())
	case query.BeforeID > 0:
		ds = ds.Where(goqu.C("id").Lt(query.BeforeID)).Order(goqu.C("id").Desc())
	default:
		ds = ds.Order(goqu.C("id").Desc())
	}
	page := AuditPage{Events: []AuditEvent{}}
	err := streamAuditEvents(ctx, q, "REBAC-LISTAUDIT", ds.Prepared(true), func(event AuditEvent) error {
		if uint(len(page.Events)) == query.Limit {
			page.HasMore = true
			return nil
		}
		page.Events = append(page.Events, event)
		return nil
	})
	if err != nil {
		return AuditPage{}, err
	}
	return page, resolveAuditResources(ctx, q, page.Events)
}

func auditEventsQuery() *goqu.SelectDataset {
	return dialect.From(auditTable).Select(
		goqu.C("id"), goqu.C("occurred_at"), goqu.C("event_type"), goqu.C("actor_key"), goqu.C("object_key"),
		goqu.L("details::text"), goqu.L("COALESCE(previous_hash, '')"), goqu.C("event_hash"),
		goqu.L("COALESCE(evidence_receipt::text, '')"),
	)
}

// streamAuditEvents passes the events selected by ds to visit in order.
func streamAuditEvents(ctx context.Context, q Queryer, code string, ds *goqu.SelectDataset, visit func(AuditEvent) error) error {
	rows, err := queryDataset(ctx, q, code, ds)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var event AuditEvent
		var details, evidence string
		if err = rows.Scan(&event.ID, &event.OccurredAt, &event.Type, &event.Actor, &event.Object,
			&details, &event.PreviousHash, &event.Hash, &evidence); err != nil {
			return fmt.Errorf("%s-SCAN: %w", code, err)
		}
		event.OccurredAt = event.OccurredAt.UTC()
		event.Details = json.RawMessage(details)
		if evidence != "" {
			event.Evidence = json.RawMessage(evidence)
		}
		if err = visit(event); err != nil {
			return err
		}
	}
	return rows.Err()
}

// AuditVerification reports the result of verifying the audit trail or a
// range of it. HeadHash and LastID identify the last verified event; a
// client continues a range with them until Complete.
type AuditVerification struct {
	Valid            bool   `json:"valid"`
	Complete         bool   `json:"complete"`
	Checked          int    `json:"checked"`
	LastID           int64  `json:"lastId,omitempty"`
	HeadHash         string `json:"headHash,omitempty"`
	FirstInvalidID   int64  `json:"firstInvalidId,omitempty"`
	Reason           string `json:"reason,omitempty"`
	EvidenceVerified int    `json:"evidenceVerified"`
	EvidenceMissing  int    `json:"evidenceMissing"`
}

// AuditRange selects the events a verification checks. A checkpoint
// (AfterID with the AfterHash retained from an earlier verification) starts
// the range after that event; Limit 0 checks all remaining events.
// ExpectedHead, retained independently of the database, is compared once
// the range reaches the end of the trail and detects removed trailing
// events.
type AuditRange struct {
	AfterID      int64
	AfterHash    string
	Limit        uint
	ExpectedHead string
}

// VerifyAuditTrail recomputes the hash chain of every audit event. With a
// store it also verifies each archived event against the WORM object.
func VerifyAuditTrail(ctx context.Context, q Queryer, store history.EvidenceStore, expectedHead string) (AuditVerification, error) {
	return VerifyAuditRange(ctx, q, store, AuditRange{ExpectedHead: expectedHead})
}

// VerifyAuditRange verifies the events of rng in order, continuing the chain
// from its checkpoint.
func VerifyAuditRange(ctx context.Context, q Queryer, store history.EvidenceStore, rng AuditRange) (AuditVerification, error) {
	report, err := verifyAuditCheckpoint(ctx, q, rng)
	if err != nil || !report.Valid {
		return report, err
	}
	return verifyAuditRows(ctx, q, store, rng, report, auditEventsQuery())
}

// VerifyArchivedAuditTrail replays the immutable pre-cutover chain from its
// original genesis, including evidence receipts, in a single read-only snapshot.
func VerifyArchivedAuditTrail(ctx context.Context, db *sql.DB, store history.EvidenceStore, expectedHead string) (AuditVerification, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return AuditVerification{}, fmt.Errorf("REBAC-ARCHIVE-BEGIN: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	meta := dialect.From(goqu.S("public").Table("basyxsystem")).Select("schema_version", "state", "enforcement_state").Order(goqu.C("identifier").Asc()).Limit(1)
	var version, state, mode string
	if _, err = queryRowDataset(ctx, tx, "REBAC-ARCHIVE-STATE", meta, &version, &state, &mode); err != nil {
		return AuditVerification{}, err
	}
	if version != common.CURRENT_DATABASE_VERSION || state != "clean" || mode != common.EnforcementMigrated {
		return AuditVerification{}, fmt.Errorf("REBAC-ARCHIVE-NOTREADY archive verification requires a completed cutover")
	}
	archived := auditEventsQuery().From(goqu.S("basyx_rebac_archive").Table(auditTable))
	return verifyAuditRows(ctx, tx, store, AuditRange{ExpectedHead: expectedHead}, AuditVerification{Valid: true}, archived)
}

func verifyAuditRows(ctx context.Context, q Queryer, store history.EvidenceStore, rng AuditRange, report AuditVerification, rows *goqu.SelectDataset) (AuditVerification, error) {
	ds := rows.Where(goqu.C("id").Gt(rng.AfterID)).Order(goqu.C("id").Asc())
	if rng.Limit > 0 {
		ds = ds.Limit(rng.Limit + 1)
	}
	report.Complete = true
	err := streamAuditEvents(ctx, q, "REBAC-VERIFYAUDIT", ds.Prepared(true), func(event AuditEvent) error {
		if !report.Valid {
			return nil
		}
		if rng.Limit > 0 && uint(report.Checked) == rng.Limit {
			report.Complete = false
			return nil
		}
		return verifyNextAuditEvent(ctx, store, event, &report)
	})
	if err == nil && report.Valid && report.Complete && rng.ExpectedHead != "" && rng.ExpectedHead != report.HeadHash {
		report.Valid, report.Reason = false, "the head of the trail differs from the expected head hash"
	}
	return report, err
}

// verifyAuditCheckpoint starts a report at the checkpoint of rng. The
// checkpoint event must still exist with the retained hash and content.
func verifyAuditCheckpoint(ctx context.Context, q Queryer, rng AuditRange) (AuditVerification, error) {
	report := AuditVerification{Valid: true}
	_, err := queryRowDataset(ctx, q, "REBAC-VERIFYAUDIT-ORIGIN", auditOrigin().Select("id", "event_hash"),
		&report.LastID, &report.HeadHash)
	if err != nil {
		return AuditVerification{}, err
	}
	if rng.AfterID == 0 || (rng.AfterID == report.LastID && rng.AfterHash == report.HeadHash) {
		return report, nil
	}
	var checkpoint *AuditEvent
	ds := auditEventsQuery().Where(goqu.C("id").Eq(rng.AfterID)).Prepared(true)
	err = streamAuditEvents(ctx, q, "REBAC-VERIFYAUDIT-CHECKPOINT", ds, func(event AuditEvent) error {
		checkpoint = &event
		return nil
	})
	if err != nil {
		return AuditVerification{}, err
	}
	if checkpoint == nil || checkpoint.Hash != rng.AfterHash {
		return AuditVerification{FirstInvalidID: rng.AfterID, Reason: "the checkpoint does not match the trail"}, nil
	}
	if recomputed, hashErr := checkpoint.computeHash(); hashErr != nil || recomputed != checkpoint.Hash {
		return AuditVerification{FirstInvalidID: rng.AfterID, Reason: "the checkpoint event content does not match its hash"}, hashErr
	}
	report.LastID, report.HeadHash = checkpoint.ID, checkpoint.Hash
	return report, nil
}

// verifyNextAuditEvent checks one event against the head of report.
func verifyNextAuditEvent(ctx context.Context, store history.EvidenceStore, event AuditEvent, report *AuditVerification) error {
	reason, err := verifyAuditEvent(ctx, store, event, report.HeadHash, report)
	if err != nil {
		return err
	}
	report.Checked++
	if reason != "" {
		report.Valid, report.FirstInvalidID, report.Reason = false, event.ID, reason
		return nil
	}
	report.LastID, report.HeadHash = event.ID, event.Hash
	return nil
}

func verifyAuditEvent(ctx context.Context, store history.EvidenceStore, event AuditEvent, previous string, report *AuditVerification) (string, error) {
	if event.PreviousHash != previous {
		return "the event does not follow its predecessor", nil
	}
	recomputed, err := event.computeHash()
	if err != nil {
		return "", err
	}
	if recomputed != event.Hash {
		return "the event content does not match its hash", nil
	}
	if store == nil {
		return "", nil
	}
	if len(event.Evidence) == 0 {
		report.EvidenceMissing++
		return "", nil
	}
	if reason := verifyAuditEvidence(ctx, store, event); reason != "" {
		return reason, nil
	}
	report.EvidenceVerified++
	return "", nil
}

func verifyAuditEvidence(ctx context.Context, store history.EvidenceStore, event AuditEvent) string {
	var receipt history.EvidenceReceipt
	if err := json.Unmarshal(event.Evidence, &receipt); err != nil {
		return "the evidence receipt is malformed"
	}
	document, err := event.evidenceDocument()
	if err != nil {
		return "the event cannot be rendered as evidence"
	}
	expected := history.SHA256Hex(document)
	if receipt.SHA256 != expected {
		return "the evidence receipt does not match the event"
	}
	if _, err = store.VerifyArtifact(ctx, receipt.Reference, expected); err != nil {
		return "the archived evidence does not match the event"
	}
	return ""
}
