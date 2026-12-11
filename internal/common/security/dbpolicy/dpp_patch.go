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

package dbpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

// OpenDPPWriter opens the scoped credential for the supported passport mutations.
func OpenDPPWriter(ctx context.Context, cfg *common.Config) (*Writer, error) {
	login, err := openLogin(ctx, cfg, "dppapiservice", "RLS_PV_DPP_WRITER_DSN", "RLS_PV_DPP_WRITER_BINDING_KEY_FILE", common.OpenDPPWritePool)
	if err != nil || login == nil {
		return nil, err
	}
	return &Writer{login}, nil
}

// PatchPassport updates the admitted existing fields and reads the committed compressed passport.
func (w *Writer) PatchPassport(ctx context.Context, revision int64, id string, raw []byte) (int, json.RawMessage, error) {
	return w.patchPassportResource(ctx, revision, id, "", raw, dppPatchFunction(raw))
}

// HasDPPElementUpdateGrant admits the signed Shell and leaves constituent checks to the write transaction.
func (w *Writer) HasDPPElementUpdateGrant(ctx context.Context, revision int64) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return false, nil
	}
	suffix, ok := strings.CutPrefix(op.Path, dppResourcePrefix)
	if !ok {
		return false, nil
	}
	id, element, ok := strings.Cut(suffix, "/elements/")
	if !ok || id == "" || element == "" {
		return false, nil
	}
	req := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: productPathDecoder.Replace(id), ElementPath: productPathDecoder.Replace(element), DPPRevision: revision}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.dpp_element_update_admission")
}

// PatchDPPElement replaces the existing flat string Property identified by the complete signed JSON path.
func (w *Writer) PatchDPPElement(ctx context.Context, revision int64, id, element string, raw []byte) (int, json.RawMessage, error) {
	return w.patchPassportResource(ctx, revision, id, element, raw, "basyx_enforcement.dpp_patch_element")
}

func (w *Writer) patchPassportResource(ctx context.Context, revision int64, id, element string, raw []byte, routine string) (int, json.RawMessage, error) {
	digest := sha256.Sum256(raw)
	path := dppResourcePrefix + productPathEncoder.Replace(id)
	if element != "" {
		path += "/elements/" + productPathEncoder.Replace(element)
	}
	req := requestEnvelope{
		Method: http.MethodPatch, Path: path, Identifier: id, ElementPath: element,
		DPPRevision: revision, DPPRepresentation: "compressed", DPPCondition: conditional.WriteValidatorSet(ctx),
		DPPMutationTimeNS: time.Now().UnixNano(), MutationHash: hex.EncodeToString(digest[:]),
	}
	receipt, err := w.patchDPPOnce(ctx, req, raw, routine)
	if dppWitnessChanged(err) || conditional.EvaluatesPreconditions(ctx) && dppSerializationConflict(err) {
		receipt, err = w.patchDPPOnce(ctx, req, raw, routine)
	}
	if err != nil {
		return dppMutationError(id, err)
	}
	return w.readPatchResponse(ctx, req, raw, receipt)
}

func dppWitnessChanged(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "40001" && pg.Message == "ENFORCEMENT-DPP-ELEMENT-WITNESSCHANGED"
}

func dppSerializationConflict(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

const dppFacilityPatch = "basyx_enforcement.dpp_patch_facility"

func (w *Writer) patchDPPOnce(ctx context.Context, req requestEnvelope, raw []byte, routine string) (string, error) {
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var previous, current string
	var accepted bool
	var receipt sql.NullString
	q, args, err := goqu.Dialect("postgres").From(goqu.Func(routine, string(raw))).
		Select("previous_validator", "current_validator", "accepted", "response_receipt").Prepared(true).ToSQL()
	if err != nil {
		return "", err
	}
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&previous, &current, &accepted, &receipt); err != nil {
		return "", err
	}
	if !accepted {
		return "", conditional.RejectedExistingWrite(ctx, previous)
	}
	if !receipt.Valid || receipt.String == "" {
		return "", errors.New("DPP-PATCH-RECEIPT missing committed response receipt")
	}
	err = conditional.CommitProtectedCompositeUpdate(ctx, tx, conditional.Ref(conditional.KindDPP, req.Identifier), previous, current)
	return receipt.String, err
}

func (w *Writer) readPatchResponse(ctx context.Context, req requestEnvelope, raw []byte, receipt string) (int, json.RawMessage, error) {
	document, err := w.projectPatchResponse(ctx, req, raw, receipt)
	if err == nil {
		return http.StatusOK, document, nil
	}
	if dppReadDenied(err) {
		return http.StatusForbidden, nil, common.NewErrDenied("DPP-PATCH-DENIED access denied")
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if missing := dppMissingError(req.Identifier, pg); missing != nil {
			return http.StatusNotFound, nil, missing
		}
		if pg.Code == "0A000" || pg.Code == "42501" {
			return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-PATCH-RESPONSE database authorization unavailable")
		}
	}
	if errors.Is(err, context.Canceled) {
		return http.StatusInternalServerError, nil, common.NewInternalServerError("DPP-RESOLVE-STARTTX " + context.Canceled.Error())
	}
	return http.StatusInternalServerError, nil, common.NewInternalServerError("DPP-PATCH-RESPONSE could not read committed passport")
}

func (w *Writer) projectPatchResponse(ctx context.Context, req requestEnvelope, raw []byte, receipt string) (json.RawMessage, error) {
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	projection := goqu.Func("basyx_enforcement.dpp_patch_response", string(raw), goqu.Cast(goqu.V(receipt), "uuid"))
	q, args, err := goqu.Dialect("postgres").Select(projection).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("DPP-PATCH-RESPONSEQUERY: %w", err)
	}
	var document json.RawMessage
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&document); err != nil {
		return nil, err
	}
	canonical, err := canonicalDPPSuccess(req.ElementPath, document)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return canonical, nil
}

func canonicalDPPSuccess(element string, doc json.RawMessage) (json.RawMessage, error) {
	if element == "" {
		return canonicalDPPDocument(doc)
	}
	return canonicalDPPScalar(doc)
}

func dppPatchFunction(raw []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err == nil && token == json.Delim('{') && decoder.More() {
		if field, err := decoder.Token(); err == nil && field == "facilityId" {
			return dppFacilityPatch
		}
	}
	return "basyx_enforcement.dpp_patch_existing_content"
}

func dppMutationError(id string, err error) (int, json.RawMessage, error) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if missing := dppMissingError(id, pg); missing != nil {
			return http.StatusNotFound, nil, missing
		}
		if dppSerializationConflict(err) {
			return http.StatusConflict, nil, conditional.ErrStaleComposite
		}
	}
	if dppReadDenied(err) {
		return http.StatusForbidden, nil, common.NewErrDenied("DPP-PATCH-DENIED access denied")
	}
	if conditional.IsPreconditionError(err) {
		return 0, nil, err
	}
	return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-PATCH-PROTECTED database authorization unavailable")
}
