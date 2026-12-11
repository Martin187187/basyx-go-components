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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/jackc/pgx/v5/pgconn"
)

// HasEmbeddedDescriptorCreateGrant checks scoped UPDATE on the addressed Shell Descriptor.
func (w *Writer) HasEmbeddedDescriptorCreateGrant(ctx context.Context) (bool, error) {
	req, ok := embeddedDescriptorCollectionRequest(ctx, http.MethodPost)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.embedded_descriptor_create_admission")
}

// CreateEmbeddedDescriptor appends one prepared child in a scoped transaction.
func (w *Writer) CreateEmbeddedDescriptor(ctx context.Context, parentID string, child model.SubmodelDescriptor) (model.SubmodelDescriptor, error) {
	req, ok := embeddedDescriptorCollectionRequest(ctx, http.MethodPost)
	if !ok || req.Identifier != parentID {
		return model.SubmodelDescriptor{}, common.NewErrDenied("DBPOLICY-EMBEDDEDESCCREATE-TARGET verified embedded descriptor required")
	}
	raw, err := canonicalSubmodelDescriptor(child)
	if err != nil {
		return model.SubmodelDescriptor{}, err
	}
	hash := sha256.Sum256(raw)
	req.MutationHash = hex.EncodeToString(hash[:])
	req.WriteCondition = conditional.WriteValidatorSet(ctx)
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.SubmodelDescriptor{}, err
	}
	defer func() { _ = tx.Rollback() }()
	return finishEmbeddedDescriptorCreate(ctx, tx, parentID, string(raw))
}

func canonicalSubmodelDescriptor(child model.SubmodelDescriptor) ([]byte, error) {
	document, err := child.ToJsonable()
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-SMDESC-ENCODE: %w", err)
	}
	if supplemental, ok := document["supplementalSemanticId"]; ok {
		document["supplementalSemanticIds"] = supplemental
		delete(document, "supplementalSemanticId")
	}
	document["endpoints"] = child.Endpoints
	data, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-MARSHAL: %w", err)
	}
	return data, nil
}

func finishEmbeddedDescriptorCreate(ctx context.Context, tx *sql.Tx, parentID, raw string) (model.SubmodelDescriptor, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.create_embedded_descriptor", raw)).
		Select("document", "previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-QUERY: %w", err)
	}
	var document []byte
	var previous int64
	var current sql.NullInt64
	var accepted bool
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&document, &previous, &current, &accepted); err != nil {
		return model.SubmodelDescriptor{}, embeddedDescriptorCreateError(err)
	}
	target := conditional.Ref(conditional.KindAASDescriptor, parentID)
	if !accepted {
		return model.SubmodelDescriptor{}, conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(target, previous), "\""))
	}
	if !current.Valid || len(document) == 0 {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-RESULT expected a stored descriptor and an updated parent revision")
	}
	stored, err := model.DecodeStoredSubmodelDescriptor(document)
	if err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-DECODE: %w", err)
	}
	if err = conditional.CommitProtectedUpdate(ctx, tx, target, previous, current.Int64); err != nil {
		return model.SubmodelDescriptor{}, err
	}
	return stored, nil
}

func embeddedDescriptorCreateError(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-EXEC: %w", err)
	}
	switch {
	case pg.Code == "42501":
		return common.NewErrDenied("Submodel Descriptor access not allowed")
	case pg.Code == "22023" && pg.Message == "ENFORCEMENT-EMBEDDEDESCCREATE-ENDPOINTS Submodel Descriptor needs at least 1 Endpoint.":
		return common.NewErrBadRequest("SMDESC-VALIDATE-ENDPOINTS Submodel Descriptor needs at least 1 Endpoint.")
	case pg.Code == "22023":
		return common.NewErrBadRequest("DBPOLICY-EMBEDDEDESCCREATE-SHAPE invalid Submodel Descriptor")
	case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-EMBEDDEDESCCREATE-PARENT":
		return common.NewErrNotFound("AAS Descriptor not found")
	case pg.Code == "23505" && pg.Message == "ENFORCEMENT-EMBEDDEDESCCREATE-DUPLICATE":
		return common.NewErrConflict("Submodel with given id already exists for this AAS")
	case pg.Code == "0A000":
		return common.NewErrServiceUnavailable("DBPOLICY-EMBEDDEDESCCREATE-POLICY unqualified embedded descriptor creation rule or payload")
	default:
		return fmt.Errorf("DBPOLICY-EMBEDDEDESCCREATE-EXEC: %w", err)
	}
}
