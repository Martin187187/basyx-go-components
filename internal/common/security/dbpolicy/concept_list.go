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
	"fmt"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// ConceptPageSelection carries the decoded public selectors inside the signed read.
type ConceptPageSelection struct {
	ShortName         string         `json:"idShort,omitempty"`
	IsCaseOf          map[string]any `json:"isCaseOf,omitempty"`
	DataSpecification map[string]any `json:"dataSpecification,omitempty"`
	Created           time.Time      `json:"createdFrom,omitzero"`
	Updated           time.Time      `json:"updatedFrom,omitzero"`
}

// ReadConceptPage visits each authorized projected document and returns its first visible continuation.
func (r *Reader) ReadConceptPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, selectors ConceptPageSelection, visit func([]byte, []byte) error) (string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	req := requestEnvelope{Method: "GET", Path: ConceptCollection, Limit: limit, Cursor: strings.TrimSpace(cursor), ConceptPage: &selectors}
	var next string
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_concept_page")).Select("document", "case_references", "next_cursor").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-CDPAGE-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-CDPAGE-EXEC: %w", err)
		}
		defer func() { _ = rows.Close() }()
		next, err = consumeConceptPage(rows, visit)
		return err
	})
	return next, err
}

func consumeConceptPage(rows *sql.Rows, visit func([]byte, []byte) error) (string, error) {
	var next string
	for rows.Next() {
		var header, refs []byte
		var cursor sql.NullString
		if err := rows.Scan(&header, &refs, &cursor); err != nil {
			return "", fmt.Errorf("DBPOLICY-CDPAGE-SCAN: %w", err)
		}
		if cursor.Valid {
			next = cursor.String
			continue
		}
		if err := visit(header, refs); err != nil {
			return "", err
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("DBPOLICY-CDPAGE-ROWS: %w", err)
	}
	return next, nil
}
