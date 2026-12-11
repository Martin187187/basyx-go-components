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
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const dppCollection = "/v1/dpps"

// HasDPPCreateGrant checks collection admission before parsing a passport body.
func (w *Writer) HasDPPCreateGrant(ctx context.Context, revision int64) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost || op.Path != dppCollection {
		return false, nil
	}
	return w.hasMutationGrant(ctx, requestEnvelope{Method: http.MethodPost, Path: dppCollection, DPPRevision: revision}, "basyx_enforcement.dpp_create_admission")
}

// CreatePassport creates the authorized Shell and selected Submodels on one primary transaction.
func (w *Writer) CreatePassport(ctx context.Context, revision int64, id string, raw []byte, step string, problem error) (int, error) {
	if (step == "complete") != (problem == nil) {
		return dppCreateError(errors.New("DPP-CREATE-VALIDATION inconsistent materialized document"))
	}
	sum := sha256.Sum256(raw)
	req := requestEnvelope{Method: http.MethodPost, Path: dppCollection, Identifier: id, DPPRevision: revision, DPPCreateValidation: step, DPPRepresentation: "compressed", MutationHash: hex.EncodeToString(sum[:])}
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return dppCreateError(err)
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.create_dpp", string(raw))).Prepared(true).ToSQL()
	if err != nil {
		return dppCreateError(err)
	}
	var tag string
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&tag); err != nil {
		var pg *pgconn.PgError
		if problem != nil && errors.As(err, &pg) && pg.Code == "22023" && pg.Message == "ENFORCEMENT-DPP-INVALIDDOCUMENT" {
			return http.StatusBadRequest, problem
		}
		return dppCreateError(err)
	}
	if tag == "" {
		return dppCreateError(errors.New("DPP-CREATE-VALIDATOR incomplete composite validator"))
	}
	if err = tx.Commit(); err != nil {
		return dppCreateError(err)
	}
	conditional.RecordCompositeCreated(ctx, conditional.Ref(conditional.KindDPP, id), tag)
	return http.StatusCreated, nil
}

func dppCreateError(err error) (int, error) {
	if dppReadDenied(err) {
		return http.StatusForbidden, common.NewErrDenied("DPP-CREATE-DENIED access denied")
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "42501" {
		if detail := dppCreateStageDenied(pg); detail != nil {
			return http.StatusForbidden, detail
		}
	}
	if errors.As(err, &pg) && pg.Code == "23505" {
		if pg.ConstraintName == "aas_aas_id_key" {
			return http.StatusConflict, fmt.Errorf("DPP-CREATEDPP-CREATEAAS create AAS: %w", common.NewErrConflict("AASREPO-NEWAAS-CONFLICT AAS with given id already exists"))
		}
		if pg.Message == "ENFORCEMENT-DPP-CREATEMEMBER" {
			return http.StatusConflict, fmt.Errorf("DPP-CREATEDPP-CREATESUBMODEL create submodel %s: %w", pg.Detail, common.NewErrConflict("SMREPO-NEWSM-CREATE-CONFLICT submodel identifier already exists"))
		}
	}
	return http.StatusServiceUnavailable, common.NewErrServiceUnavailable("DPP-CREATE-PROTECTED database authorization unavailable")
}

func dppCreateStageDenied(pg *pgconn.PgError) error {
	switch pg.Message {
	case "ENFORCEMENT-DPP-CREATE-AAS-DENIED":
		return fmt.Errorf("DPP-CREATEDPP-CREATEAAS create AAS: %w", common.NewErrDenied("AASREPO-NEWAAS-ABACDENIED created AAS is not accessible under ABAC constraints"))
	case "ENFORCEMENT-DPP-CREATE-AAS-HIDDEN":
		return fmt.Errorf("DPP-CREATEDPP-CREATEAAS create AAS: %w", common.NewErrDenied("AASREPO-NEWAAS-CHKDUP-ABACDENIED existing AAS is not accessible under ABAC constraints"))
	case "ENFORCEMENT-DPP-CREATE-SUBMODEL-DENIED":
		return fmt.Errorf("DPP-CREATEDPP-CREATESUBMODEL create submodel %s: %w", pg.Detail, common.NewErrDenied("SMREPO-NEWSM-ABACDENIED Created submodel is not accessible under ABAC constraints"))
	case "ENFORCEMENT-DPP-CREATE-SUBMODEL-HIDDEN":
		return fmt.Errorf("DPP-CREATEDPP-CREATESUBMODEL create submodel %s: %w", pg.Detail, common.NewErrDenied("SMREPO-NEWSM-CHKDUP-ABACDENIED existing submodel is not accessible under ABAC constraints"))
	}
	return nil
}
