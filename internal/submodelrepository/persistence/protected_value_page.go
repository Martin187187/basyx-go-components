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

package persistence

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

// GetProtectedSubmodelValues returns only the named values and continuation that this request may read.
func (s *SubmodelDatabase) GetProtectedSubmodelValues(ctx context.Context, limit int32, cursor string, options dbpolicy.SubmodelPageOptions) ([]map[string]any, string, error) {
	if s.protectedReader == nil {
		return nil, "", common.NewErrServiceUnavailable("SMREPO-VALUEPAGE-READER scoped reader required")
	}
	page := valuePage{roots: make([]map[string]any, 0)}
	err := s.protectedReader.ReadSubmodelValuePage(ctx, s.db, limit, cursor, options, func(tx *sql.Tx) error {
		return page.read(ctx, tx)
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("SMREPO-VALUEPAGE-PROJECTION unqualified policy or value representation")
	}
	if err != nil {
		return nil, "", err
	}
	return page.roots, page.next, nil
}

// GetProtectedSubmodelValue reads only the value of the addressed resource and its validator.
func (s *SubmodelDatabase) GetProtectedSubmodelValue(ctx context.Context, id, level string, includeBlob bool) (map[string]any, error) {
	if s.protectedReader == nil {
		return nil, common.NewErrServiceUnavailable("SMREPO-ROOTVALUE-READER scoped reader required")
	}
	var value map[string]any
	var revision int64
	err := s.protectedReader.ReadSubmodel(ctx, s.db, id, level, includeBlob, true, func(tx *sql.Tx) error {
		var readErr error
		value, revision, readErr = ReadProtectedSubmodelValue(ctx, tx)
		return readErr
	})
	if err := protectedSubmodelReadError(id, err); err != nil {
		return nil, err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision)
	return value, nil
}

// ReadProtectedSubmodelValue decodes the single value projection and revision of a direct or Shell-linked request.
func ReadProtectedSubmodelValue(ctx context.Context, tx *sql.Tx) (map[string]any, int64, error) {
	var page valuePage
	if err := page.read(ctx, tx); err != nil {
		return nil, 0, err
	}
	if len(page.roots) == 0 {
		return nil, 0, sql.ErrNoRows
	}
	if !page.revision.Valid || len(page.roots) != 1 {
		return nil, 0, common.NewInternalServerError("SMREPO-ROOTVALUE-RESULT expected one addressed Submodel and revision")
	}
	return page.roots[0], page.revision.Int64, nil
}

// GetProtectedElementValues reads only the authorized members of an addressed element page.
func (s *SubmodelDatabase) GetProtectedElementValues(ctx context.Context, id, level, cursor string, limit int32, includeBlob bool) ([]map[string]any, string, error) {
	pageLimit := int(limit)
	if pageLimit == 0 {
		pageLimit = int(common.DefaultPageLimit(ctx))
	}
	var result []map[string]any
	var next string
	err := s.protectedReader.ReadTopElementValuePage(ctx, s.db, id, level, cursor, pageLimit, includeBlob, func(tx *sql.Tx) error {
		var err error
		result, next, err = ReadProtectedElementValuePage(ctx, tx, id)
		return err
	})
	if err := protectedSubmodelReadError(id, err); err != nil {
		return nil, "", err
	}
	return result, next, nil
}

// ReadProtectedElementValuePage decodes the addressed value page and observes its authorized revision.
func ReadProtectedElementValuePage(ctx context.Context, tx *sql.Tx, id string) ([]map[string]any, string, error) {
	page := valuePage{namedResults: make([]map[string]any, 0)}
	if err := page.readProjection(ctx, tx, "basyx_enforcement.read_element_value_page"); err != nil {
		return nil, "", err
	}
	if !page.revision.Valid {
		return nil, "", common.NewErrNotFound(id)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), page.revision.Int64)
	return page.namedResults, page.next, nil
}

type valuePage struct {
	roots        []map[string]any
	namedResults []map[string]any
	containers   map[int64]map[string]any
	next         string
	revision     sql.NullInt64
}

type valuePageRow struct {
	owner, slot, parent, revision sql.NullInt64
	name, next                    sql.NullString
	value                         json.RawMessage
}

func (p *valuePage) read(ctx context.Context, tx *sql.Tx) error {
	return p.readProjection(ctx, tx, "basyx_enforcement.read_submodel_value_page")
}

func (p *valuePage) readProjection(ctx context.Context, tx *sql.Tx, projection string) error {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func(projection)).
		Select("owner_slot", "slot", "parent_slot", "member_name", "member_value", "next_cursor", "resource_revision").
		Order(goqu.C("owner_slot").Asc().NullsLast(), goqu.C("slot").Asc()).ToSQL()
	if err != nil {
		return common.NewInternalServerError("SMREPO-VALUEPAGE-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var row valuePageRow
		var value []byte
		if err := rows.Scan(&row.owner, &row.slot, &row.parent, &row.name, &value, &row.next, &row.revision); err != nil {
			return err
		}
		row.value = value
		if err := p.add(row); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (p *valuePage) add(r valuePageRow) error {
	if r.next.Valid {
		p.next = r.next.String
		return nil
	}
	if r.slot.Valid && r.slot.Int64 == 0 && r.owner.Int64 == int64(len(p.roots))+1 {
		root := make(map[string]any)
		p.roots = append(p.roots, root)
		p.containers = map[int64]map[string]any{0: root}
		p.revision = r.revision
		return nil
	}
	if !r.slot.Valid || !r.owner.Valid || r.owner.Int64 != int64(len(p.roots)) || !r.name.Valid {
		return common.NewInternalServerError("SMREPO-VALUEPAGE-MEMBER invalid value member")
	}
	parent := p.containers[r.parent.Int64]
	if p.namedResults != nil && !r.parent.Valid {
		parent = make(map[string]any, 1)
		p.namedResults = append(p.namedResults, parent)
	}
	if parent == nil {
		return common.NewInternalServerError("SMREPO-VALUEPAGE-PARENT projected member requires a visible parent")
	}
	if r.value != nil {
		value, err := publicMemberValue(r.value)
		if err != nil {
			return err
		}
		parent[r.name.String] = value
		return nil
	}
	collection := make(map[string]any)
	p.containers[r.slot.Int64] = collection
	parent[r.name.String] = collection
	return nil
}

func publicMemberValue(value json.RawMessage) (any, error) {
	if len(value) > 0 && value[0] == '{' {
		var ref model.ReferenceElementValue
		if err := json.Unmarshal(value, &ref); err != nil {
			return nil, common.NewInternalServerError("SMREPO-VALUEPAGE-JSON " + err.Error())
		}
		if ref.Type != "" {
			return ref, nil
		}
	}
	return value, nil
}
