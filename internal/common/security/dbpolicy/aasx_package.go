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
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// AASXPackageDescription contains the fields released by the fixed package list.
type AASXPackageDescription struct {
	Identifier string
	AASIDs     []string
}

// ReadAASXPackagePage reads an authorized numeric page without opening any package content.
func (r *Reader) ReadAASXPackagePage(ctx context.Context, primary *sql.DB, limit int32, cursor int64, aasID string) ([]AASXPackageDescription, int64, error) {
	req := requestEnvelope{Method: http.MethodGet, Path: "/packages", Limit: limit, Cursor: strconv.FormatInt(cursor, 10), PackageAASID: aasID}
	var packages []AASXPackageDescription
	var next int64
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_aasx_package_page")).
			Select("package_identifier", "aas_identifiers", "next_cursor").Prepared(true).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-AASXPAGE-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			if common.IsPostgresErrorCode(err, "0A000") {
				return common.NewErrServiceUnavailable("DBPOLICY-AASXPAGE-PROFILE unqualified package list policy")
			}
			return fmt.Errorf("DBPOLICY-AASXPAGE-EXEC: %w", err)
		}
		defer func() { _ = rows.Close() }()
		packages, next, err = consumeAASXPackagePage(rows)
		return err
	})
	return packages, next, err
}

func consumeAASXPackagePage(rows *sql.Rows) ([]AASXPackageDescription, int64, error) {
	var result []AASXPackageDescription
	var next int64
	for rows.Next() {
		var id sql.NullString
		var aasIDs []byte
		var cursor sql.NullInt64
		if err := rows.Scan(&id, &aasIDs, &cursor); err != nil {
			return nil, 0, fmt.Errorf("DBPOLICY-AASXPAGE-SCAN: %w", err)
		}
		if cursor.Valid {
			next = cursor.Int64
			continue
		}
		descriptor := AASXPackageDescription{Identifier: id.String}
		if err := json.Unmarshal(aasIDs, &descriptor.AASIDs); err != nil {
			return nil, 0, fmt.Errorf("DBPOLICY-AASXPAGE-DECODE: %w", err)
		}
		result = append(result, descriptor)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("DBPOLICY-AASXPAGE-ROWS: %w", err)
	}
	return result, next, nil
}
