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
	"net/http"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// ConceptRecentChange contains the fields released by the fixed recent-changes read.
type ConceptRecentChange struct {
	ID        string
	CreatedAt string
	UpdatedAt string
}

// ReadConceptRecentChanges reads the authorized page of live Concept Description timestamps.
func (r *Reader) ReadConceptRecentChanges(ctx context.Context, primary *sql.DB, limit int32, cursor string, created, updated time.Time) ([]ConceptRecentChange, string, error) {
	selectors := ConceptPageSelection{
		Created: created.UTC().Truncate(time.Microsecond),
		Updated: updated.UTC().Truncate(time.Microsecond),
	}
	req := requestEnvelope{Method: http.MethodGet, Path: auth.ConceptDescriptionRecentChangesPattern,
		Limit: limit, Cursor: strings.TrimSpace(cursor), ConceptPage: &selectors}
	var changes []ConceptRecentChange
	var next string
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_concept_recent_changes")).
			Select("identifier", "created_at", "updated_at", "next_cursor").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-CDRECENT-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-CDRECENT-EXEC: %w", err)
		}
		defer func() { _ = rows.Close() }()
		changes, next, err = consumeConceptRecentChanges(rows)
		return err
	})
	return changes, next, err
}

func consumeConceptRecentChanges(rows *sql.Rows) ([]ConceptRecentChange, string, error) {
	changes := make([]ConceptRecentChange, 0)
	var next string
	for rows.Next() {
		var id, created, updated, cursor sql.NullString
		if err := rows.Scan(&id, &created, &updated, &cursor); err != nil {
			return nil, "", fmt.Errorf("DBPOLICY-CDRECENT-SCAN: %w", err)
		}
		if cursor.Valid {
			next = cursor.String
			continue
		}
		if createdAt, updatedAt, ok := common.RecentChangeTimestampsFromFields(&created.String, &updated.String); ok {
			changes = append(changes, ConceptRecentChange{ID: id.String, CreatedAt: createdAt, UpdatedAt: updatedAt})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("DBPOLICY-CDRECENT-ROWS: %w", err)
	}
	return changes, next, nil
}
