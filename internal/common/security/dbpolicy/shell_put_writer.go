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

// PutShell binds and executes a conditional Shell replacement on one scoped writer transaction.
func (w *Writer) PutShell(ctx context.Context, identifier, raw string) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, ShellCollection+"/", identifier, "") {
		return false, fmt.Errorf("DBPOLICY-PUTSHELL-TARGET verified Shell target required")
	}
	hash := sha256.Sum256([]byte(raw))
	req := requestEnvelope{Method: http.MethodPut, Path: op.Path, Identifier: identifier, MutationHash: hex.EncodeToString(hash[:])}
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindAAS, identifier)
	written, err := writeResourcePut(ctx, target, func(apply bool, expected *bool) (resourcePutResult, error) {
		return runShellPut(ctx, tx, raw, apply, expected)
	})
	if err != nil {
		return false, err
	}
	if !written.current.Valid {
		return false, fmt.Errorf("DBPOLICY-PUTSHELL-REVISION no commit revision returned for Shell replacement")
	}
	return written.existed, conditional.CommitProtectedPut(ctx, tx, target, written.existed, written.previous, written.current.Int64)
}

type resourcePutResult struct {
	existed  bool
	previous int64
	current  sql.NullInt64
}

func writeResourcePut(ctx context.Context, target conditional.ResourceRef, run func(bool, *bool) (resourcePutResult, error)) (resourcePutResult, error) {
	var expected *bool
	if conditional.EvaluatesPreconditions(ctx) {
		before, err := run(false, nil)
		if err != nil {
			return resourcePutResult{}, err
		}
		if err := conditional.CheckProtectedPut(ctx, target, before.existed, before.previous); err != nil {
			return resourcePutResult{}, err
		}
		expected = &before.existed
	}
	written, err := run(true, expected)
	if err != nil || written.current.Valid {
		return written, err
	}
	if err := conditional.CheckProtectedPut(ctx, target, written.existed, written.previous); err != nil {
		return resourcePutResult{}, err
	}
	return run(true, &written.existed)
}

func runShellPut(ctx context.Context, tx *sql.Tx, raw string, apply bool, expected *bool) (resourcePutResult, error) {
	var result resourcePutResult
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_shell", raw, apply, expected)).
		Select("existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return result, fmt.Errorf("DBPOLICY-PUTSHELL-QUERY: %w", err)
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(&result.existed, &result.previous, &result.current)
	return result, shellPutError(err)
}

func shellPutError(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "42501" && pg.Message == "ENFORCEMENT-PUTSHELL-EXISTING":
			return common.NewErrDenied("AASREPO-PUTAAS-ABACDENIED existing AAS is not accessible under ABAC constraints")
		case pg.Code == "42501" && pg.Message == "ENFORCEMENT-PUTSHELL-PROPOSED":
			return common.NewErrDenied("AASREPO-PUTAAS-ABACDENIED written AAS is not accessible under ABAC constraints")
		case pg.Code == "42501":
			return common.NewErrDenied("AASREPO-PUTAAS-ABACDENIED replacement denied")
		case pg.Code == "22023":
			return common.NewErrBadRequest("AASREPO-PUTAAS-SHAPE invalid Shell replacement")
		case pg.Code == "0A000":
			return common.NewErrServiceUnavailable("AASREPO-PUTAAS-PROFILE unqualified Shell replacement policy or payload")
		}
	}
	return fmt.Errorf("DBPOLICY-PUTSHELL-EXEC: %w", err)
}
