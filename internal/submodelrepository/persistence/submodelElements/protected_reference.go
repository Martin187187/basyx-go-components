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

package submodelelements

import (
	"context"
	"database/sql"
	"errors"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/jackc/pgx/v5/pgconn"
)

// ReadProtectedReference builds the signed path's reference from its permitted key types.
func ReadProtectedReference(ctx context.Context, tx *sql.Tx, id, path string) (types.IReference, error) {
	segments, err := parseReferencePathSegments(path)
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDREF-NILTX transaction must not be nil")
	}
	if id == "" {
		return nil, common.NewErrBadRequest("SMREPO-GETSMEBYPATH-EMPTYSMID Submodel id must not be empty")
	}
	query, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.read_element", id, path, false)).
		Select("model_kind", "submodel_revision").Order(goqu.C("ordinal").Asc()).Prepared(true).ToSQL()
	if err != nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDREF-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, protectedAddressReadError(id, err)
	}
	defer func() { _ = rows.Close() }()
	kinds := make([]types.ModelType, 0, len(segments))
	var revision int64
	for rows.Next() {
		var kind types.ModelType
		if err := rows.Scan(&kind, &revision); err != nil {
			return nil, protectedReadError(err)
		}
		kinds = append(kinds, kind)
	}
	if err := rows.Err(); err != nil {
		return nil, protectedAddressReadError(id, err)
	}
	if len(kinds) != len(segments) {
		return nil, newSubmodelElementReferenceNotFoundError(id, path)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision)
	return buildSubmodelElementReference(id, segments, kinds)
}

// ReadProtectedElementReferencePage builds only the authorized top-level references.
func ReadProtectedElementReferencePage(ctx context.Context, tx *sql.Tx, id string) ([]types.IReference, string, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_reference_page")).Select("element_path", "model_kind", "continuation", "submodel_revision").Order(goqu.C("page_slot").Asc()).ToSQL()
	if err != nil {
		return nil, "", common.NewInternalServerError("SMREPO-SMEREFPAGE-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", protectedReadError(err)
	}
	defer func() { _ = rows.Close() }()
	var refs []types.IReference
	var continuation string
	var revision sql.NullInt64
	for rows.Next() {
		var path, next sql.NullString
		var kind sql.NullInt32
		if err := rows.Scan(&path, &kind, &next, &revision); err != nil {
			return nil, "", protectedReadError(err)
		}
		if !path.Valid {
			continue
		}
		segments, err := parseReferencePathSegments(path.String)
		if err != nil {
			return nil, "", err
		}
		ref, err := buildSubmodelElementReference(id, segments, []types.ModelType{types.ModelType(kind.Int32)})
		if err != nil {
			return nil, "", err
		}
		refs = append(refs, ref)
		if next.Valid {
			continuation = next.String
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", protectedReadError(err)
	}
	if !revision.Valid {
		return nil, "", common.NewErrNotFound(id)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision.Int64)
	return refs, continuation, nil
}

func protectedAddressReadError(id string, err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "P0002" && (failure.Message == "ENFORCEMENT-REFERENCE-SUBMODEL" || failure.Message == "ENFORCEMENT-PATH-SUBMODEL") {
		return common.NewErrNotFound(id)
	}
	return protectedReadError(err)
}
