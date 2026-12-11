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

func matchesSubmodelWriteResource(path, identifier string) bool {
	return common.MatchesResourcePath(path, SubmodelCollection+"/", identifier, "") ||
		common.MatchesResourcePath(path, SubmodelCollection+"/", identifier, "/$signed")
}

// PutSubmodel replaces the verified graph or creates its resource under the same signed PUT.
func (w *Writer) PutSubmodel(ctx context.Context, identifier, raw string) (updated bool, changed bool, err error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPut || !matchesSubmodelWriteResource(op.Path, identifier) {
		return false, false, fmt.Errorf("DBPOLICY-PUTSM-TARGET verified Submodel target required")
	}
	if _, derived := auth.ReBACSourceFromContext(ctx); w.rebacEnabled && derived {
		return false, false, common.NewErrServiceUnavailable("DBPOLICY-PUTSM-DERIVATION qualified direct Submodel replacement required")
	}
	return w.putVerifiedSubmodel(ctx, requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier}, raw)
}

func linkedSubmodelPutRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPut {
		return requestEnvelope{}, false
	}
	return linkedSubmodelPutPath(op.Path)
}

func linkedSubmodelPutPath(path string) (requestEnvelope, bool) {
	req, representation, ok := linkedSubmodelPath(http.MethodPut, path)
	return req, ok && representation == LinkedFull && req.ElementPath == "" && !strings.HasSuffix(path, "/")
}

// HasLinkedSubmodelPutGrant checks for same-scope permission on the addressed Submodel.
func (w *Writer) HasLinkedSubmodelPutGrant(ctx context.Context) (bool, error) {
	req, ok := linkedSubmodelPutRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.linked_submodel_put_admission")
}

// PutLinkedSubmodel authorizes and commits the replacement and its Shell reference in one transaction.
func (w *Writer) PutLinkedSubmodel(ctx context.Context, shell, identifier, raw string) (bool, bool, error) {
	req, ok := linkedSubmodelPutRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != identifier {
		return false, false, common.NewErrDenied("AASREPO-PUTSMBYID-TARGET verified Shell and Submodel required")
	}
	return w.putVerifiedSubmodel(ctx, req, raw)
}

// VerifyLinkedSubmodelPutShell preserves enclosing Shell authorization before reporting an invalid body.
func (w *Writer) VerifyLinkedSubmodelPutShell(ctx context.Context, shell, identifier, raw string) error {
	req, ok := linkedSubmodelPutRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != identifier {
		return common.NewErrDenied("AASREPO-PUTSMBYID-TARGET verified Shell and Submodel required")
	}
	digest := sha256.Sum256([]byte(raw))
	req.MutationHash = hex.EncodeToString(digest[:])
	q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.check_linked_submodel_put_shell", raw)).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("AASREPO-PUTSMBYID-SHELLCHECK: %w", err)
	}
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, q, args...)
	return submodelPutError(err, true)
}

func (w *Writer) putVerifiedSubmodel(ctx context.Context, req requestEnvelope, raw string) (updated bool, changed bool, err error) {
	hash := sha256.Sum256([]byte(raw))
	req.MutationHash = hex.EncodeToString(hash[:])
	for attempt := 0; ; attempt++ {
		updated, changed, err = w.putSubmodel(ctx, req, raw)
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return updated, changed, err
		}
	}
}

func (w *Writer) putSubmodel(ctx context.Context, req requestEnvelope, raw string) (bool, bool, error) {
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindSubmodel, req.Identifier)
	written, err := writeResourcePut(ctx, target, func(apply bool, expected *bool) (resourcePutResult, error) {
		return runSubmodelPut(ctx, tx, raw, apply, expected, req.ShellIdentifier != "")
	})
	if err != nil {
		return false, false, err
	}
	if !written.current.Valid {
		return false, false, fmt.Errorf("DBPOLICY-PUTSM-REVISION no commit revision returned for Submodel replacement")
	}
	err = conditional.CommitProtectedPut(ctx, tx, target, written.existed, written.previous, written.current.Int64)
	return written.existed, written.previous != written.current.Int64, err
}

func runSubmodelPut(ctx context.Context, tx *sql.Tx, raw string, apply bool, expected *bool, linked bool) (resourcePutResult, error) {
	var result resourcePutResult
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_submodel", raw, apply, expected)).
		Select("existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return result, fmt.Errorf("DBPOLICY-PUTSM-QUERY: %w", err)
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(&result.existed, &result.previous, &result.current)
	return result, submodelPutError(err, linked)
}

func submodelPutError(err error, linked bool) error {
	if linked {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			switch {
			case pg.Code == "BX001":
				return err
			case pg.Code == "42501" && pg.Message == "ENFORCEMENT-PUTSM-STORED-DENIED":
				return common.NewErrDenied("SMREPO-PUTSM-ABACDENIED Existing submodel is not accessible under ABAC constraints")
			case pg.Code == "42501" && pg.Message == "ENFORCEMENT-PUTSM-PROPOSED-DENIED":
				return common.NewErrDenied("SMREPO-PUTSM-ABACDENIED Written submodel is not accessible under ABAC constraints")
			}
		}
	}
	switch {
	case err == nil:
		return nil
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("SMREPO-PUTSM-ABACDENIED replacement denied under the active policy")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("SMREPO-PUTSM-SHAPE unqualified replacement graph or policy")
	case common.IsPostgresErrorCode(err, "22023"):
		return common.NewErrBadRequest("SMREPO-PUTSM-DOCUMENT invalid replacement document")
	case common.IsPostgresErrorCode(err, "23505"):
		return common.NewErrConflict("SMREPO-PUTSM-DUPLICATE duplicate Submodel element path")
	default:
		return fmt.Errorf("DBPOLICY-PUTSM-EXEC: %w", err)
	}
}
