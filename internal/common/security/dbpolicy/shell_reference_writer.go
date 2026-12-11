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

func shellReferencePost(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost {
		return requestEnvelope{}, false
	}
	part, found := strings.CutPrefix(op.Path, ShellCollection+"/")
	if !found {
		return requestEnvelope{}, false
	}
	raw, found := strings.CutSuffix(part, "/submodel-refs")
	id, err := common.DecodeAPIIdentifier(raw)
	if !found || err != nil || !common.MatchesResourcePath(op.Path, ShellCollection+"/", id, "/submodel-refs") {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id}, true
}

// HasShellReferenceAppendGrant checks the scoped Shell update relationship on the signed route.
func (w *Writer) HasShellReferenceAppendGrant(ctx context.Context) (bool, error) {
	req, ok := shellReferencePost(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.shell_reference_append_admission")
}

// AppendShellReference stores the complete signed reference and commits the enclosing Shell revision.
func (w *Writer) AppendShellReference(ctx context.Context, id, raw string) error {
	req, ok := shellReferencePost(ctx)
	if !ok || req.Identifier != id {
		return fmt.Errorf("DBPOLICY-APPENDREF-TARGET verified Shell reference target required")
	}
	hash := sha256.Sum256([]byte(raw))
	req.MutationHash = hex.EncodeToString(hash[:])
	req.WriteCondition = conditional.WriteValidatorSet(ctx)
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.append_shell_reference", raw)).Select("previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("DBPOLICY-APPENDREF-QUERY: %w", err)
	}
	var previous, current int64
	var accepted bool
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&previous, &current, &accepted); err != nil {
		return fmt.Errorf("DBPOLICY-APPENDREF-EXEC: %w", err)
	}
	target := conditional.Ref(conditional.KindAAS, id)
	if !accepted {
		return conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(target, previous), "\""))
	}
	return conditional.CommitProtectedUpdate(ctx, tx, target, previous, current)
}

func shellReferenceDelete(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	segments := strings.Split(op.Path, "/")
	if !ok || op.Method != http.MethodDelete || len(segments) != 5 || segments[0] != "" ||
		segments[1] != "shells" || segments[3] != "submodel-refs" {
		return requestEnvelope{}, false
	}
	parent, parentErr := common.DecodeAPIIdentifier(segments[2])
	target, targetErr := common.DecodeAPIIdentifier(segments[4])
	if parentErr != nil || targetErr != nil {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, ShellIdentifier: parent, Identifier: target}, true
}

// HasShellReferenceDeleteGrant checks the scoped Shell update relationship on the signed route.
func (w *Writer) HasShellReferenceDeleteGrant(ctx context.Context) (bool, error) {
	req, ok := shellReferenceDelete(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.shell_reference_delete_admission")
}

// DeleteShellReference removes one signed reference and advances the enclosing Shell revision.
func (w *Writer) DeleteShellReference(ctx context.Context, parent, target string) error {
	req, ok := shellReferenceDelete(ctx)
	if !ok || req.ShellIdentifier != parent || req.Identifier != target {
		return common.NewErrDenied("AASREPO-DELSMREF-TARGET verified Shell reference target required")
	}
	hash := sha256.Sum256(nil)
	req.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return conditional.CommitProtectedDelete(ctx, tx, conditional.Ref(conditional.KindAAS, parent), func(remove bool) (int64, error) {
		return deleteShellReference(ctx, tx, req, remove)
	})
}

func deleteShellReference(ctx context.Context, tx *sql.Tx, req requestEnvelope, remove bool) (int64, error) {
	q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_shell_reference", remove)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("AASREPO-DELSMREF-QUERY: %w", err)
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&revision); err != nil {
		return 0, shellReferenceDeleteError(req, err)
	}
	return revision, nil
}

func shellReferenceDeleteError(req requestEnvelope, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-DELETEREF-MISSING-SHELL":
			return common.NewErrNotFound("AASREPO-DELSMREF-AASNOTFOUND Asset Administration Shell with ID '" + req.ShellIdentifier + "' not found")
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-DELETEREF-MISSING-REFERENCE":
			return common.NewErrNotFound("AASREPO-DELSMREF-SMREFNOTFOUND Submodel reference to Submodel with ID '" + req.Identifier + "' not found in Asset Administration Shell with ID '" + req.ShellIdentifier + "'")
		case pg.Code == "42501":
			return common.NewErrDenied("AASREPO-DELSMREF-ABACDENIED deleting this submodel reference is not allowed")
		case pg.Code == "0A000":
			return common.NewErrServiceUnavailable("AASREPO-DELSMREF-PROFILE Shell reference deletion requires a qualified policy")
		}
	}
	return fmt.Errorf("AASREPO-DELSMREF-EXEC: %w", err)
}
