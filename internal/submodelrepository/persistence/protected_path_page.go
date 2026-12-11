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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	elements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	"github.com/jackc/pgx/v5/pgtype"
)

func (s *SubmodelDatabase) protectedPathPage(ctx context.Context, limit int32, root, path, shortName string, semantic types.IReference, level string) (elements.SubmodelPathPage, error) {
	result := elements.SubmodelPathPage{Paths: []string{}}
	options := dbpolicy.SubmodelPageOptions{IDShort: shortName, SemanticID: semantic, Level: level}
	err := s.protectedReader.ReadSubmodelPaths(ctx, s.db, limit, root, path, options, func(tx *sql.Tx) error {
		query, params, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_paths")).Select("element_path", "continuation_root", "continuation_path").ToSQL()
		if err != nil {
			return common.NewInternalServerError("SMREPO-PATHPAGE-BUILD " + err.Error())
		}
		rows, err := tx.QueryContext(ctx, query, params...)
		if err != nil {
			return pathPageReadError(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var element string
			var nextRoot, nextPath sql.NullString
			if err := rows.Scan(&element, &nextRoot, &nextPath); err != nil {
				return common.NewInternalServerError("SMREPO-PATHPAGE-SCAN " + err.Error())
			}
			result.Paths = append(result.Paths, element)
			result.NextSubmodelCursor = nextRoot.String
			result.NextPathCursor = nextPath.String
		}
		if err := rows.Err(); err != nil {
			return pathPageReadError(err)
		}
		return nil
	})
	return result, err
}

func pathPageReadError(err error) error {
	if common.IsPostgresErrorCode(err, "0A000") {
		return common.NewErrServiceUnavailable("SMREPO-PATHPAGE-UNQUALIFIED unsupported path policy or structure")
	}
	return common.NewInternalServerError("SMREPO-PATHPAGE-READ " + err.Error())
}

func (s *SubmodelDatabase) protectedAddressedPaths(ctx context.Context, id, level, cursor string, limit *int) ([]string, string, error) {
	paths := []string{}
	var next string
	var revision int64

	err := s.protectedReader.ReadAddressedPaths(ctx, s.db, id, level, cursor, limit, func(tx *sql.Tx) error {
		if limit == nil {
			return ReadProtectedRootPaths(ctx, tx, &paths, &revision)
		}
		return ReadProtectedElementPathsPage(ctx, tx, &paths, &next, &revision)
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, "", common.NewErrNotFound(id)
	case common.IsPostgresErrorCode(err, "0A000"):
		return nil, "", common.NewErrServiceUnavailable("SMREPO-ADDRESSEDPATHS-UNQUALIFIED unsupported path policy or structure")
	case err != nil:
		return nil, "", err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision)
	return paths, next, nil
}

// ReadProtectedElementPathsPage decodes the paths and validator for one authorized child page.
func ReadProtectedElementPathsPage(ctx context.Context, tx *sql.Tx, paths *[]string, next *string, revision *int64) error {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_path_page")).Select("element_path", "continuation", "submodel_revision").ToSQL()
	if err != nil {
		return common.NewInternalServerError("SMREPO-ADDRESSEDPATHS-BUILD " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	received := false
	var path, more sql.NullString
	for rows.Next() {
		if err := rows.Scan(&path, &more, revision); err != nil {
			return err
		}
		received = true
		if path.Valid {
			*paths = append(*paths, path.String)
		}
		*next = more.String
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !received {
		return sql.ErrNoRows
	}
	return nil
}

// ReadProtectedRootPaths decodes the path batches and revision returned for the signed direct or Shell-linked request.
func ReadProtectedRootPaths(ctx context.Context, tx *sql.Tx, paths *[]string, revision *int64) error {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_root_paths")).Select("packed_paths", "submodel_revision").Order(goqu.C("page_slot").Asc()).ToSQL()
	if err != nil {
		return common.NewInternalServerError("SMREPO-ROOTPATHS-BUILD " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	received := false
	typeMap := pgtype.NewMap()
	var packed sql.RawBytes
	var batch []string
	for rows.Next() {
		if err := rows.Scan(&packed, revision); err != nil {
			return err
		}
		received = true
		if packed != nil {
			if err := typeMap.Scan(pgtype.TextArrayOID, pgtype.BinaryFormatCode, packed, &batch); err != nil {
				return common.NewInternalServerError("SMREPO-ROOTPATHS-ARRAY " + err.Error())
			}
			*paths = append(*paths, batch...)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !received {
		return sql.ErrNoRows
	}
	return nil
}
