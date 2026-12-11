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

// ReadShellAssetInformation assembles only the fields returned for the signed projection.
func (r *Reader) ReadShellAssetInformation(ctx context.Context, primary *sql.DB, identifier string) (map[string]any, error) {
	var result map[string]any
	var revision int64
	err := r.readRoot(ctx, primary, identifier, "/shells/", "/asset-information", func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_asset_information")).Select("body", "ordinal", "part").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-ASSETINFO-BUILD: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		result, revision, err = readAssetInformationRows(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAAS, identifier), revision)
	return result, nil
}

type assetProjectionField int

const (
	assetHeader assetProjectionField = iota
	assetID
	externalSubject
	supplementalSemanticID
)

type visibleAssetID struct {
	identity, subject []byte
	supplements       [][]byte
}
type assetDocument struct {
	header   []byte
	ids      []visibleAssetID
	capacity int
}

func readAssetInformationRows(rows *sql.Rows) (map[string]any, int64, error) {
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, 0, err
		}
		return nil, 0, sql.ErrNoRows
	}
	var revision int64
	var field assetProjectionField
	var doc assetDocument
	if err := rows.Scan(&doc.header, &revision, &field); err != nil {
		return nil, 0, err
	}
	if field != assetHeader || !projectedObject(doc.header) {
		return nil, 0, fmt.Errorf("DBPOLICY-ASSETINFO-HEADER malformed projection header")
	}
	for rows.Next() {
		var body []byte
		var slot int
		if err := rows.Scan(&body, &slot, &field); err != nil {
			return nil, 0, err
		}
		if err := doc.add(field, slot, body); err != nil {
			return nil, 0, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	result, err := doc.object()
	if err != nil {
		return nil, 0, fmt.Errorf("DBPOLICY-ASSETINFO-JSON: %w", err)
	}
	return result, revision, nil
}

func projectedObject(body []byte) bool {
	return len(body) >= 2 && body[0] == '{' && body[len(body)-1] == '}'
}

func (d *assetDocument) add(field assetProjectionField, slot int, body []byte) error {
	if !projectedObject(body) {
		return fmt.Errorf("DBPOLICY-ASSETINFO-DOCUMENT malformed projected object")
	}
	if field == assetID {
		if slot != len(d.ids)+1 {
			return fmt.Errorf("DBPOLICY-ASSETINFO-ORDINAL invalid asset identifier position")
		}
		d.ids = append(d.ids, visibleAssetID{identity: body})
		d.capacity += len(body) + 1
		return nil
	}
	if slot < 1 || slot > len(d.ids) {
		return fmt.Errorf("DBPOLICY-ASSETINFO-ORDINAL reference outside visible identifier array")
	}
	id := &d.ids[slot-1]
	switch field {
	case externalSubject:
		if id.subject != nil {
			return fmt.Errorf("DBPOLICY-ASSETINFO-SUBJECT repeated external subject")
		}
		id.subject = body
		d.capacity += len(body) + len(`,"externalSubjectId":`)
	case supplementalSemanticID:
		if len(id.supplements) == 0 {
			d.capacity += len(`,"supplementalSemanticIds":[]`)
		}
		id.supplements = append(id.supplements, body)
		d.capacity += len(body) + 1
	default:
		return fmt.Errorf("DBPOLICY-ASSETINFO-FIELD unknown projected asset field")
	}
	return nil
}
func (d *assetDocument) json() []byte {
	if len(d.ids) == 0 {
		return d.header
	}
	body := make([]byte, 0, len(d.header)+d.capacity+len(`,"specificAssetIds":[]`))
	body = append(body, d.header[:len(d.header)-1]...)
	body = append(body, `,"specificAssetIds":[`...)
	for i, asset := range d.ids {
		if i != 0 {
			body = append(body, ',')
		}
		body = asset.appendJSON(body)
	}
	return append(body, ']', '}')
}

func (d *assetDocument) object() (map[string]any, error) {
	var assetInformation map[string]any
	if err := json.Unmarshal(d.json(), &assetInformation); err != nil {
		return nil, err
	}
	return assetInformation, nil
}

func (a *visibleAssetID) appendJSON(body []byte) []byte {
	body = append(body, a.identity[:len(a.identity)-1]...)
	if a.subject != nil {
		body = append(body, `,"externalSubjectId":`...)
		body = append(body, a.subject...)
	}
	if len(a.supplements) > 0 {
		body = append(body, `,"supplementalSemanticIds":[`...)
		for i, ref := range a.supplements {
			if i != 0 {
				body = append(body, ',')
			}
			body = append(body, ref...)
		}
		body = append(body, ']')
	}
	return append(body, '}')
}
