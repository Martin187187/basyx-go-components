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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// ReadShellRecentChanges projects only authorized changes from the signed collection.
func (r *Reader) ReadShellRecentChanges(ctx context.Context, primary *sql.DB, limit int32, cursor, name string,
	assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime,
) ([]model.AssetAdministrationShellRecentChange, string, error) {
	request := shellListRequest(auth.ShellRecentChangesPattern, limit, cursor, name, assets, created, updated)
	var changes []model.AssetAdministrationShellRecentChange
	var next string
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_recent_changes")).Select("body", "ordinal", "part").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-SHELLRECENT-BUILD: %w", err)
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-SHELLRECENT-QUERY: %w", err)
		}
		defer func() { _ = rows.Close() }()
		changes, next, err = consumeShellRecentChanges(rows)
		return err
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("DBPOLICY-SHELLRECENT-UNQUALIFIED this policy or stored representation is outside the protected Shell recent-changes projection")
	}
	return changes, next, err
}

const (
	shellRecentHeader = -1
	shellRecentCursor = -2
)

func consumeShellRecentChanges(rows *sql.Rows) ([]model.AssetAdministrationShellRecentChange, string, error) {
	result := make([]model.AssetAdministrationShellRecentChange, 0)
	var next string
	var document assetDocument
	for rows.Next() {
		var body []byte
		var slot, part int
		if err := rows.Scan(&body, &slot, &part); err != nil {
			return nil, "", fmt.Errorf("DBPOLICY-SHELLRECENT-SCAN: %w", err)
		}
		switch part {
		case shellRecentHeader, shellRecentCursor:
			var err error
			result, err = appendShellRecentChange(result, document)
			if err != nil {
				return nil, "", err
			}
			document = assetDocument{}
			if part == shellRecentHeader {
				document.header = body
			} else if err := json.Unmarshal(body, &next); err != nil {
				return nil, "", fmt.Errorf("DBPOLICY-SHELLRECENT-CURSOR: %w", err)
			}
		default:
			if document.header == nil {
				return nil, "", fmt.Errorf("DBPOLICY-SHELLRECENT-OWNER asset without a Shell change header")
			}
			if err := document.add(assetProjectionField(part), slot, body); err != nil {
				return nil, "", err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("DBPOLICY-SHELLRECENT-ROWS: %w", err)
	}
	result, err := appendShellRecentChange(result, document)
	return result, next, err
}

func appendShellRecentChange(changes []model.AssetAdministrationShellRecentChange, document assetDocument) ([]model.AssetAdministrationShellRecentChange, error) {
	if document.header == nil {
		return changes, nil
	}
	if !projectedObject(document.header) {
		return nil, fmt.Errorf("DBPOLICY-SHELLRECENT-HEADER malformed Shell change header")
	}
	var change model.AssetAdministrationShellRecentChange
	if err := json.Unmarshal(document.json(), &change); err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLRECENT-DOCUMENT: %w", err)
	}
	if change.Id == "" {
		return nil, fmt.Errorf("DBPOLICY-SHELLRECENT-ID missing authorized Shell identifier")
	}
	if created, updated, ok := common.RecentChangeTimestampsFromFields(&change.CreatedAt, &change.UpdatedAt); ok {
		change.CreatedAt, change.UpdatedAt = created, updated
		changes = append(changes, change)
	}
	return changes, nil
}
