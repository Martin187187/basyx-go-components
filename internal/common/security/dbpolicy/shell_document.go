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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
)

const (
	shellDocumentHeader    assetProjectionField = -1
	shellSubmodelReference assetProjectionField = supplementalSemanticID + 1
)

// ReadShellDocument binds an ordinary Shell GET to a fixed authorized projection.
func (r *Reader) ReadShellDocument(ctx context.Context, primary *sql.DB, identifier string) (map[string]any, error) {
	document, revision, err := r.readShellDocument(ctx, primary, identifier, "")
	if err == nil {
		conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAAS, identifier), revision)
	}
	return document, err
}

// ReadSignedShellDocument binds the signing input to the addressed $signed operation.
func (r *Reader) ReadSignedShellDocument(ctx context.Context, primary *sql.DB, identifier string) (map[string]any, error) {
	document, _, err := r.readShellDocument(ctx, primary, identifier, "/$signed")
	return document, err
}

func (r *Reader) readShellDocument(ctx context.Context, primary *sql.DB, identifier, suffix string) (map[string]any, int64, error) {
	var document map[string]any
	var revision int64
	err := r.readRoot(ctx, primary, identifier, "/shells/", suffix, func(tx *sql.Tx) error {
		var err error
		document, revision, err = readBoundShellDocument(ctx, tx)
		return err
	})
	return document, revision, err
}

func readBoundShellDocument(ctx context.Context, tx *sql.Tx) (map[string]any, int64, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_document")).
		Select("body", "ordinal", "part").ToSQL()
	if err != nil {
		return nil, 0, fmt.Errorf("DBPOLICY-SHELLDOC-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("DBPOLICY-SHELLDOC-EXEC: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return consumeShellDocument(rows)
}

func consumeShellDocument(rows *sql.Rows) (map[string]any, int64, error) {
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, 0, err
		}
		return nil, 0, sql.ErrNoRows
	}
	var body []byte
	var revision int64
	var part assetProjectionField
	if err := rows.Scan(&body, &revision, &part); err != nil {
		return nil, 0, fmt.Errorf("DBPOLICY-SHELLDOC-HEADER: %w", err)
	}
	if part != shellDocumentHeader {
		return nil, 0, fmt.Errorf("DBPOLICY-SHELLDOC-HEADER malformed Shell projection")
	}
	document, err := decodeShellDocumentHeader(body)
	if err != nil {
		return nil, 0, err
	}
	if err := buildShellDocument(document, rows); err != nil {
		return nil, 0, err
	}
	return document, revision, nil
}

func decodeShellDocumentHeader(body []byte) (map[string]any, error) {
	if !projectedObject(body) {
		return nil, fmt.Errorf("DBPOLICY-SHELLDOC-HEADER malformed Shell projection")
	}
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLDOC-HEADER-JSON: %w", err)
	}
	return document, nil
}

type shellDocumentParts struct {
	asset      assetDocument
	references []any
}

func (d *shellDocumentParts) add(part assetProjectionField, position int, body []byte) error {
	switch part {
	case assetHeader:
		if d.asset.header != nil || !projectedObject(body) {
			return fmt.Errorf("DBPOLICY-SHELLDOC-ASSET malformed Asset Information header")
		}
		d.asset.header = body
	case shellSubmodelReference:
		var reference map[string]any
		if !projectedObject(body) {
			return fmt.Errorf("DBPOLICY-SHELLDOC-REFERENCE malformed Submodel reference")
		}
		if err := json.Unmarshal(body, &reference); err != nil {
			return fmt.Errorf("DBPOLICY-SHELLDOC-REFERENCE-JSON: %w", err)
		}
		d.references = append(d.references, reference)
	default:
		return d.asset.add(part, position, body)
	}
	return nil
}

func buildShellDocument(document map[string]any, rows *sql.Rows) error {
	var parts shellDocumentParts
	for rows.Next() {
		var body []byte
		var position int
		var part assetProjectionField
		if err := rows.Scan(&body, &position, &part); err != nil {
			return fmt.Errorf("DBPOLICY-SHELLDOC-SCAN: %w", err)
		}
		if err := parts.add(part, position, body); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("DBPOLICY-SHELLDOC-ROWS: %w", err)
	}
	return parts.finish(document)
}

func (d *shellDocumentParts) finish(document map[string]any) error {
	if d.asset.header == nil {
		return fmt.Errorf("DBPOLICY-SHELLDOC-ASSET missing Asset Information header")
	}
	assetInformation, err := d.asset.object()
	if err != nil {
		return fmt.Errorf("DBPOLICY-SHELLDOC-ASSET-JSON: %w", err)
	}
	document["assetInformation"] = assetInformation
	if len(d.references) != 0 {
		document["submodels"] = d.references
	}
	return nil
}
