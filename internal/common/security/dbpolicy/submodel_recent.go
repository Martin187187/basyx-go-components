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
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// SubmodelRecentChange is the dated metadata returned by the authorized database projection.
type SubmodelRecentChange struct {
	Identifier              string
	CreatedAt               string
	UpdatedAt               string
	SemanticID              types.IReference
	SupplementalSemanticIDs []types.IReference
}

// ReadSubmodelRecentChanges binds the cursor, typed selectors and cutoffs for the ABAC-only route.
func (r *Reader) ReadSubmodelRecentChanges(ctx context.Context, primary *sql.DB, limit int32, cursor string, options SubmodelPageOptions) ([]SubmodelRecentChange, string, error) {
	selection := submodelPageSelection{
		ShortName: options.IDShort, CreatedCutoff: recentChangeCutoff(options.CreatedFrom), UpdatedCutoff: recentChangeCutoff(options.UpdatedFrom),
	}
	req, err := submodelPageRequest(auth.SubmodelRecentChangesPattern, limit, cursor, selection, options.SemanticID)
	if err != nil {
		return nil, "", err
	}
	var result []SubmodelRecentChange
	var next string
	err = r.read(ctx, primary, req, func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_recent_changes")).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-SMRECENT-BUILD: %w", err)
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-SMRECENT-QUERY: %w", err)
		}
		defer func() { _ = rows.Close() }()
		result, next, err = consumeSubmodelRecentChanges(rows)
		return err
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("DBPOLICY-SMRECENT-UNQUALIFIED this policy or stored representation is outside the protected Submodel recent-changes projection")
	}
	return result, next, err
}

func recentChangeCutoff(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func consumeSubmodelRecentChanges(rows *sql.Rows) ([]SubmodelRecentChange, string, error) {
	result := make([]SubmodelRecentChange, 0)
	next := ""
	for rows.Next() {
		var row SubmodelRecentChange
		var created, updated sql.NullString
		var semantic, supplemental []byte
		var continuation bool
		if err := rows.Scan(&row.Identifier, &created, &updated, &semantic, &supplemental, &continuation); err != nil {
			return nil, "", fmt.Errorf("DBPOLICY-SMRECENT-SCAN: %w", err)
		}
		if continuation {
			next = row.Identifier
			continue
		}
		if err := readRecentChangeReferences(&row, semantic, supplemental); err != nil {
			return nil, "", err
		}
		var ok bool
		if row.CreatedAt, row.UpdatedAt, ok = common.RecentChangeTimestampsFromFields(&created.String, &updated.String); ok {
			result = append(result, row)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("DBPOLICY-SMRECENT-ROWS: %w", err)
	}
	return result, next, nil
}

func readRecentChangeReferences(row *SubmodelRecentChange, semantic, supplemental []byte) error {
	var err error
	row.SemanticID, err = common.ParseReferenceJSON(semantic)
	if err != nil {
		return fmt.Errorf("DBPOLICY-SMRECENT-SEMANTIC: %w", err)
	}
	row.SupplementalSemanticIDs, err = common.ParseReferencesJSONArray(supplemental)
	if err != nil {
		return fmt.Errorf("DBPOLICY-SMRECENT-SUPPLEMENTAL: %w", err)
	}
	return nil
}
