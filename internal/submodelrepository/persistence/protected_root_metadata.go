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
// Author: Jannik Fried (Fraunhofer IESE)

package persistence

import (
	"context"
	"database/sql"
	"errors"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	elements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
)

func (s *SubmodelDatabase) getProtectedSubmodel(ctx context.Context, id, level string, metadataOnly, includeBlob bool) (types.ISubmodel, error) {
	var sm types.ISubmodel
	var revision int64
	read := func(tx *sql.Tx) error {
		var err error
		sm, revision, err = ReadProtectedSubmodel(ctx, tx, metadataOnly)
		return err
	}
	var err error
	if metadataOnly {
		err = s.protectedReader.ReadSubmodelMetadata(ctx, s.db, id, read)
	} else {
		err = s.protectedReader.ReadSubmodel(ctx, s.db, id, level, includeBlob, false, read)
	}
	if err := protectedSubmodelReadError(id, err); err != nil {
		return nil, err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision)
	return sm, nil
}

// ReadProtectedSubmodel decodes the approved header and optional model elements in the signed read transaction.
func ReadProtectedSubmodel(ctx context.Context, tx *sql.Tx, metadataOnly bool) (types.ISubmodel, int64, error) {
	var revision sql.NullInt64
	sm, err := readPointSubmodelHeader(ctx, tx, &revision)
	if err != nil || metadataOnly {
		return sm, revision.Int64, err
	}
	if err = elements.ReadProjectedPageElements(ctx, tx, []types.ISubmodel{sm}); err != nil {
		return nil, 0, err
	}
	return sm, revision.Int64, nil
}

// ReadProtectedSerializationSubmodel decodes the scoped model and tracks its projected File owners.
func ReadProtectedSerializationSubmodel(ctx context.Context, tx *sql.Tx) (types.ISubmodel, map[*types.File]string, error) {
	var revision sql.NullInt64
	submodel, err := readPointSubmodelHeader(ctx, tx, &revision)
	if err != nil {
		return nil, nil, err
	}
	files, err := elements.ReadProjectedSerializationElements(ctx, tx, submodel)
	return submodel, files, err
}

func readPointSubmodelHeader(ctx context.Context, tx *sql.Tx, revision *sql.NullInt64) (types.ISubmodel, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_metadata")).
		Select("identifier", "id_short", "category", "kind", "description", "display_name", "administration", "embedded_specifications",
			"supplemental_semantic_ids", "extensions", "qualifiers", "semantic_id", "submodel_revision").Prepared(true).ToSQL()
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		return scanSubmodelMetadataRow(rows, revision)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, sql.ErrNoRows
}

func protectedSubmodelReadError(id string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return common.NewErrNotFound(id)
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("SMREPO-ROOTREAD-UNSUPPORTED unqualified Submodel representation")
	case common.IsErrServiceUnavailable(err):
		return err
	default:
		return common.NewInternalServerError("SMREPO-ROOTREAD-READ " + err.Error())
	}
}
