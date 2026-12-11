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

package sequences

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

func validateStoredShellExtensions(ctx context.Context, tx *sql.Tx) error {
	extensions := goqu.C("extensions_payload")
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.S("public").Table("aas_payload")).
		Select("aas_id", extensions).
		Where(extensions.NotIn(goqu.Cast(goqu.V("[]"), "jsonb"), goqu.Cast(goqu.V("null"), "jsonb"))).
		Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("BASYXCFG-SHELLEXTENSIONS-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("BASYXCFG-SHELLEXTENSIONS-READ: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var count, first int64
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return fmt.Errorf("BASYXCFG-SHELLEXTENSIONS-SCAN: %w", err)
		}
		if _, err := common.ParseExtensionsJSON(raw); err != nil {
			if count == 0 || id < first {
				first = id
			}
			count++
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("BASYXCFG-SHELLEXTENSIONS-ITERATE: %w", err)
	}
	if count != 0 {
		return fmt.Errorf("BASYXCFG-SHELLEXTENSIONS-INVALID %d Shell extension payload(s) failed SDK decoding; first aas_payload.aas_id=%d", count, first)
	}
	return nil
}
