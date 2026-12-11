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
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

// HasDPPDeleteGrant checks the live Shell grant for the signed DELETE route.
func (w *Writer) HasDPPDeleteGrant(ctx context.Context, revision int64) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodDelete {
		return false, nil
	}
	encoded, ok := strings.CutPrefix(op.Path, dppResourcePrefix)
	if !ok || encoded == "" || strings.Contains(encoded, "/") {
		return false, nil
	}
	req := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: productPathDecoder.Replace(encoded), DPPRevision: revision}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.dpp_delete_admission")
}

// DeletePassport removes the Shell and metadata under the locked composite validator.
func (w *Writer) DeletePassport(ctx context.Context, revision int64, id string) (int, error) {
	empty := sha256.Sum256(nil)
	req := requestEnvelope{Method: http.MethodDelete, Path: dppResourcePrefix + productPathEncoder.Replace(id),
		Identifier: id, DPPRevision: revision, DPPRepresentation: "compressed", DPPCondition: conditional.WriteValidatorSet(ctx), MutationHash: hex.EncodeToString(empty[:])}
	err := w.deletePassportOnce(ctx, req)
	if err == nil {
		return http.StatusNoContent, nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Message {
		case "ENFORCEMENT-DPP-PATCHSHELL":
			return http.StatusNotFound, fmt.Errorf("DPP-DELDPP-GETAAS get AAS %s: %w", id, common.NewErrNotFound("AASREPO-GETAASBYIDFORUPDATE-AASNOTFOUND Asset Administration Shell with ID '"+id+"' not found"))
		case "ENFORCEMENT-DPP-DELETE-METADATADENIED":
			return http.StatusNotFound, fmt.Errorf("DPP-DELDPP-GETSUBMODEL get submodel %s: %w", pg.Detail, common.NewErrNotFound(pg.Detail))
		case "ENFORCEMENT-DPP-DENIED":
			return http.StatusForbidden, common.NewErrDenied("DPP-DELETE-DENIED access denied")
		}
	}
	if conditional.IsPreconditionError(err) {
		return 0, err
	}
	if dppSerializationConflict(err) {
		return http.StatusConflict, conditional.ErrStaleComposite
	}
	return http.StatusServiceUnavailable, common.NewErrServiceUnavailable("DPP-DELETE-PROTECTED database authorization unavailable")
}

func (w *Writer) deletePassportOnce(ctx context.Context, req requestEnvelope) error {
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.delete_dpp")).Select("previous_validator", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return err
	}
	var previous string
	var accepted bool
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&previous, &accepted); err != nil {
		return err
	}
	if !accepted {
		return conditional.RejectedExistingWrite(ctx, previous)
	}
	return conditional.CommitProtectedCompositeDelete(ctx, tx, conditional.Ref(conditional.KindDPP, req.Identifier), previous)
}
