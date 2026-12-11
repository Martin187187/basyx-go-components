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

package common

import (
	"database/sql"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/pagination"
)

// ReadIdentifierPage separates the first visible lookahead identifier from the returned page.
func ReadIdentifierPage(rows *sql.Rows, limit int32, scanCode, iterCode string) ([]string, string, error) {
	defer func() { _ = rows.Close() }()

	identifiers := make([]string, 0, pagination.BufferCapacity(int(limit)+1))
	nextCursor := ""
	for rows.Next() {
		var identifier string
		if err := rows.Scan(&identifier); err != nil {
			return nil, "", NewInternalServerError(scanCode + " " + err.Error())
		}
		if limit > 0 && len(identifiers) == int(limit) {
			nextCursor = identifier
			continue
		}
		identifiers = append(identifiers, identifier)
	}
	if err := rows.Err(); err != nil {
		return nil, "", NewInternalServerError(iterCode + " " + err.Error())
	}

	return identifiers, nextCursor, nil
}
