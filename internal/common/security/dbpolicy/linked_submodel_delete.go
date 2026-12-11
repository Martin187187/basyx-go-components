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

func linkedSubmodelDeleteRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodDelete || strings.HasSuffix(op.Path, "/") {
		return requestEnvelope{}, false
	}
	req, representation, ok := linkedSubmodelPath(op.Method, op.Path)
	return req, ok && representation == LinkedFull && req.ElementPath == ""
}

// HasLinkedSubmodelDeleteGrant checks scoped admission for the bound target DELETE.
func (w *Writer) HasLinkedSubmodelDeleteGrant(ctx context.Context) (bool, error) {
	req, ok := linkedSubmodelDeleteRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.linked_submodel_delete_admission")
}

// DeleteLinkedSubmodel removes the same signed reference and Submodel in one transaction.
func (w *Writer) DeleteLinkedSubmodel(ctx context.Context, shell, identifier string) error {
	req, ok := linkedSubmodelDeleteRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != identifier {
		return common.NewErrDenied("AASREPO-DELSMBYID-TARGET verified Shell and Submodel required")
	}
	hash := sha256.Sum256(nil)
	req.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindSubmodel, identifier)
	return conditional.CommitProtectedDelete(ctx, tx, target, func(remove bool) (int64, error) {
		return deleteLinkedSubmodel(ctx, tx, req, remove)
	})
}

func deleteLinkedSubmodel(ctx context.Context, tx *sql.Tx, req requestEnvelope, remove bool) (int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_linked_submodel", remove)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("AASREPO-DELSMBYID-QUERY: %w", err)
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&revision); err != nil {
		return 0, linkedSubmodelDeleteError(req, err)
	}
	return revision, nil
}

func linkedSubmodelDeleteError(req requestEnvelope, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "BX001" || pg.Code == "BX002":
			return err
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-LINKEDDELETE-SHELL-MISSING":
			return LinkedDeleteShellNotFound(req.ShellIdentifier, err)
		case pg.Code == "P0002":
			return common.NewErrNotFound("SMREPO-DELSM-NOTFOUND Submodel with ID '" + req.Identifier + "' not found")
		case pg.Code == "42501":
			return common.NewErrDenied("SMREPO-DELSM-ABACDENIED Deleting this submodel is not allowed")
		case pg.Code == "0A000":
			return common.NewErrServiceUnavailable("AASREPO-DELSMBYID-PROFILE deletion requires a qualified policy, attachment and recorder profile")
		}
	}
	return fmt.Errorf("AASREPO-DELSMBYID-EXEC: %w", err)
}

// LinkedDeleteShellNotFound reports the ordinary enclosing Shell check failure after authorization.
func LinkedDeleteShellNotFound(identifier string, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Message == "ENFORCEMENT-LINKEDDELETE-SHELL-MISSING" {
		return common.NewErrNotFound("AASREPO-CHECKDELSMREF-AASNOTFOUND Asset Administration Shell with ID '" + identifier + "' not found")
	}
	return common.NewErrNotFound("AASREPO-CHECKDELSMREF-NOTFOUND Asset Administration Shell not found")
}
