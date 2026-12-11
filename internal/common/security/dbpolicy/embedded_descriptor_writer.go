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

// Package dbpolicy binds verified request identity to protected database operations.
package dbpolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
)

// HasEmbeddedDescriptorDeleteGrant checks the caller's scoped parent UPDATE relationship.
func (w *Writer) HasEmbeddedDescriptorDeleteGrant(ctx context.Context) (bool, error) {
	request, ok := embeddedDescriptorRequest(ctx, http.MethodDelete)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.embedded_descriptor_delete_admission")
}

// DeleteEmbeddedDescriptor deletes the authorized child and advances its retained parent's revision.
func (w *Writer) DeleteEmbeddedDescriptor(ctx context.Context, parentID, childID string) error {
	request, ok := embeddedDescriptorRequest(ctx, http.MethodDelete)
	if !ok || request.ShellIdentifier != parentID || request.Identifier != childID {
		return common.NewErrDenied("DBPOLICY-EMBEDDEDESCDELETE-TARGET verified embedded descriptor required")
	}
	hash := sha256.Sum256(nil)
	request.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindAASDescriptor, parentID)
	return conditional.CommitProtectedDelete(ctx, tx, target, func(remove bool) (int64, error) {
		return deleteEmbeddedDescriptor(ctx, tx, remove)
	})
}

func deleteEmbeddedDescriptor(ctx context.Context, tx *sql.Tx, remove bool) (int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.delete_embedded_descriptor", remove)).
		Select("previous_revision", "outcome").Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("DBPOLICY-EMBEDDEDESCDELETE-QUERY: %w", err)
	}
	var revision sql.NullInt64
	var outcome string
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&revision, &outcome); err != nil {
		switch {
		case common.IsPostgresErrorCode(err, "42501"):
			return 0, common.NewErrDenied("DBPOLICY-EMBEDDEDESCDELETE-DENIED Submodel Descriptor access not allowed")
		case common.IsPostgresErrorCode(err, "0A000"):
			return 0, common.NewErrServiceUnavailable("DBPOLICY-EMBEDDEDESCDELETE-POLICY unqualified embedded descriptor deletion rule")
		default:
			return 0, fmt.Errorf("DBPOLICY-EMBEDDEDESCDELETE-EXEC: %w", err)
		}
	}
	switch outcome {
	case "missing-parent":
		return 0, common.NewErrNotFound("AAS Descriptor not found")
	case "missing-child":
		return 0, common.NewErrNotFound("Submodel Descriptor not found")
	case "authorized":
		if revision.Valid {
			return revision.Int64, nil
		}
	}
	return 0, fmt.Errorf("DBPOLICY-EMBEDDEDESCDELETE-RESULT unexpected database report")
}
