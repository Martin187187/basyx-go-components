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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/jackc/pgx/v5/pgconn"
)

// HasEmbeddedDescriptorPutGrant checks scoped UPDATE on the addressed Shell Descriptor.
func (w *Writer) HasEmbeddedDescriptorPutGrant(ctx context.Context) (bool, error) {
	request, ok := embeddedDescriptorRequest(ctx, http.MethodPut)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.embedded_descriptor_put_admission")
}

// PutEmbeddedDescriptor checks the locked child and commits an authorized create or replacement.
func (w *Writer) PutEmbeddedDescriptor(ctx context.Context, parentID, childID string, child model.SubmodelDescriptor) (model.SubmodelDescriptor, bool, error) {
	req, ok := embeddedDescriptorRequest(ctx, http.MethodPut)
	if !ok || req.ShellIdentifier != parentID || req.Identifier != childID || child.Id != childID {
		return model.SubmodelDescriptor{}, false, common.NewErrDenied("DBPOLICY-EMBEDDEDESCPUT-TARGET verified embedded descriptor required")
	}
	raw, err := canonicalSubmodelDescriptor(child)
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	hash := sha256.Sum256(raw)
	req.MutationHash = hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindAASDescriptor, parentID)
	return finishEmbeddedDescriptorPut(ctx, tx, target, string(raw))
}

type descriptorPutResult struct {
	document []byte
	existed  bool
	previous int64
	current  sql.NullInt64
}

func writeEmbeddedDescriptorPut(ctx context.Context, tx *sql.Tx, target conditional.ResourceRef, raw string) (descriptorPutResult, error) {
	return checkAndApplyDescriptorPut(ctx, target, true, func(apply bool) (descriptorPutResult, error) {
		return runEmbeddedDescriptorPut(ctx, tx, raw, apply)
	})
}

func finishEmbeddedDescriptorPut(ctx context.Context, tx *sql.Tx, target conditional.ResourceRef, raw string) (model.SubmodelDescriptor, bool, error) {
	result, err := writeEmbeddedDescriptorPut(ctx, tx, target, raw)
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	if !result.current.Valid || (!result.existed && result.current.Int64 <= result.previous) {
		return model.SubmodelDescriptor{}, false, fmt.Errorf("DBPOLICY-EMBEDDEDESCPUT-REVISION expected committed parent revision")
	}
	var response model.SubmodelDescriptor
	if !result.existed {
		response, err = model.DecodeStoredSubmodelDescriptor(result.document)
		if err != nil {
			return model.SubmodelDescriptor{}, false, fmt.Errorf("DBPOLICY-EMBEDDEDESCPUT-DECODE: %w", err)
		}
	}
	err = conditional.CommitProtectedPut(ctx, tx, target, true, result.previous, result.current.Int64)
	return response, !result.existed, err
}

func runEmbeddedDescriptorPut(ctx context.Context, tx *sql.Tx, raw string, apply bool) (descriptorPutResult, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_embedded_descriptor", raw, apply)).
		Select("document", "child_existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return descriptorPutResult{}, fmt.Errorf("DBPOLICY-EMBEDDEDESCPUT-QUERY: %w", err)
	}
	var result descriptorPutResult
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&result.document, &result.existed, &result.previous, &result.current); err != nil {
		return descriptorPutResult{}, embeddedDescriptorPutError(err)
	}
	return result, nil
}

func embeddedDescriptorPutError(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return fmt.Errorf("DBPOLICY-EMBEDDEDESCPUT-EXEC: %w", err)
	}
	switch {
	case pg.Code == "42501":
		return common.NewErrDenied("Submodel Descriptor access not allowed")
	case pg.Code == "22023":
		return embeddedDescriptorCreateError(err)
	case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-EMBEDDEDESCPUT-PARENT":
		return common.NewErrNotFound("AAS Descriptor not found")
	case pg.Code == "0A000":
		return common.NewErrServiceUnavailable("DBPOLICY-EMBEDDEDESCPUT-POLICY unqualified embedded descriptor write rule or payload")
	default:
		return fmt.Errorf("DBPOLICY-EMBEDDEDESCPUT-EXEC: %w", err)
	}
}
