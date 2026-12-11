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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
)

// ReadProtectedPaths loads only the ordered paths authorized for this representation.
func ReadProtectedPaths(ctx context.Context, tx *sql.Tx, id, path, level string) ([]string, error) {
	if tx == nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDPATHS-NILTX transaction must not be nil")
	}
	query, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.read_element_paths", id, path, level == "core")).
		Select("element_path", "submodel_revision").Order(goqu.C("element_path").Asc()).Prepared(true).ToSQL()
	if err != nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDPATHS-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, protectedAddressReadError(id, err)
	}
	defer func() { _ = rows.Close() }()
	var result []string
	var revision int64
	for rows.Next() {
		var visible string
		if err := rows.Scan(&visible, &revision); err != nil {
			return nil, protectedReadError(err)
		}
		result = append(result, visible)
	}
	if err := rows.Err(); err != nil {
		return nil, protectedAddressReadError(id, err)
	}
	if len(result) == 0 {
		return nil, common.NewErrNotFound("SubmodelElement with idShort or path '" + path + "' not found in submodel '" + id + "'")
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision)
	return result, nil
}
