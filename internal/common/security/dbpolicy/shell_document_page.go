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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

const shellDocumentCursor assetProjectionField = -2

// ReadShellDocumentPage projects the authorized full Shell collection in one signed snapshot.
func (r *Reader) ReadShellDocumentPage(ctx context.Context, primary *sql.DB, limit int32, cursor, name string, assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime) ([]map[string]any, string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	request := shellListRequest(ShellCollection, limit, cursor, name, assets, created, updated)
	return r.readShellDocumentPage(ctx, primary, request)
}

// ReadShellFullQuery projects authorized Shell documents for the original signed POST query.
func (r *Reader) ReadShellFullQuery(ctx context.Context, primary *sql.DB, limit int32, cursor string, query grammar.Query) ([]map[string]any, string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	request := requestEnvelope{Method: "POST", Path: "/query/shells", Limit: limit, Cursor: cursor, Query: &query}
	return r.readShellDocumentPage(ctx, primary, request)
}

func (r *Reader) readShellDocumentPage(ctx context.Context, primary *sql.DB, request requestEnvelope) ([]map[string]any, string, error) {
	var documents []map[string]any
	var next string
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_document_page")).
			Select("body", "ordinal", "part").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-SHELLPAGE-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-SHELLPAGE-EXEC: %w", err)
		}
		defer func() { _ = rows.Close() }()
		documents, next, err = consumeShellDocumentPage(rows)
		return err
	})
	return documents, next, err
}

type shellDocumentPage struct {
	documents []map[string]any
	current   map[string]any
	parts     shellDocumentParts
	cursor    string
}

func consumeShellDocumentPage(rows *sql.Rows) ([]map[string]any, string, error) {
	page := shellDocumentPage{documents: make([]map[string]any, 0)}
	for rows.Next() {
		var body []byte
		var position int64
		var part assetProjectionField
		if err := rows.Scan(&body, &position, &part); err != nil {
			return nil, "", fmt.Errorf("DBPOLICY-SHELLPAGE-SCAN: %w", err)
		}
		if err := page.add(part, position, body); err != nil {
			return nil, "", err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("DBPOLICY-SHELLPAGE-ROWS: %w", err)
	}
	if err := page.finishDocument(); err != nil {
		return nil, "", err
	}
	return page.documents, page.cursor, nil
}

func (p *shellDocumentPage) add(part assetProjectionField, position int64, body []byte) error {
	if p.cursor != "" {
		return fmt.Errorf("DBPOLICY-SHELLPAGE-CURSOR projection returned data after the cursor")
	}
	switch part {
	case shellDocumentHeader:
		if err := p.finishDocument(); err != nil {
			return err
		}
		var err error
		p.current, err = decodeShellDocumentHeader(body)
		return err
	case shellDocumentCursor:
		if err := json.Unmarshal(body, &p.cursor); err != nil || p.cursor == "" {
			return fmt.Errorf("DBPOLICY-SHELLPAGE-CURSOR malformed lookahead cursor")
		}
		return nil
	default:
		if p.current == nil {
			return fmt.Errorf("DBPOLICY-SHELLPAGE-HEADER data without a Shell header")
		}
		return p.parts.add(part, int(position), body)
	}
}

func (p *shellDocumentPage) finishDocument() error {
	if p.current == nil {
		return nil
	}
	if err := p.parts.finish(p.current); err != nil {
		return err
	}
	p.documents = append(p.documents, p.current)
	p.parts = shellDocumentParts{}
	p.current = nil
	return nil
}
