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

package rlspv

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/FriedJannik/aas-go-sdk/stringification"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
)

const maxElements = 1000

// Filter constrains queries against already authorized view columns.
type Filter struct {
	SubmodelID string
	IDShort    string
	MinValue   *float64
}

// Element is the flat protected-view representation, including hierarchy IDs.
type Element struct {
	AuthID       string  `json:"authId"`
	SubmodelID   string  `json:"submodelId"`
	ParentAuthID string  `json:"parentAuthId"`
	IDShort      string  `json:"idShort"`
	ModelType    string  `json:"modelType"`
	ValueType    string  `json:"valueType,omitempty"`
	Value        *string `json:"value"`
}

// Submodel contains the supported AAS core representation.
type Submodel struct {
	ModelType string  `json:"modelType"`
	ID        string  `json:"id"`
	IDShort   *string `json:"idShort,omitempty"`
	Elements  []*Node `json:"submodelElements"`
	authID    string
}

// Node represents a Property or SubmodelElementCollection.
type Node struct {
	ModelType string `json:"modelType"`
	IDShort   string `json:"idShort"`
	ValueType string `json:"valueType,omitempty"`
	Value     any    `json:"value,omitempty"`
}

// ListSubmodels lists at most 100 authorized Submodels with their visible hierarchy.
func (s *Store) ListSubmodels(ctx context.Context) ([]Submodel, error) {
	result := make([]Submodel, 0)
	err := s.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		result, err = selectSubmodelHeaders(ctx, tx)
		if err != nil {
			return err
		}
		return loadSubmodelListTrees(ctx, tx, result)
	})
	return result, err
}

func selectSubmodelHeaders(ctx context.Context, tx *sql.Tx) ([]Submodel, error) {
	result := make([]Submodel, 0)
	query, args, err := dialect.From("aas_read.submodels").
		Select("auth_id", "id", "id_short").Order(goqu.C("id").Asc()).Limit(100).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("RLS-PV-LIST-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("RLS-PV-LIST-EXECUTE: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		item := Submodel{ModelType: "Submodel", Elements: []*Node{}}
		if err = rows.Scan(&item.authID, &item.ID, &item.IDShort); err != nil {
			return nil, fmt.Errorf("RLS-PV-LIST-SCAN: %w", err)
		}
		result = append(result, item)
	}
	return result, wrapRowsError(rows.Err())
}

func loadSubmodelListTrees(ctx context.Context, tx *sql.Tx, items []Submodel) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	for index := range items {
		ids[index] = items[index].ID
	}
	headers := dialect.From("aas_read.submodels").Select("id").Where(goqu.C("id").In(ids))
	perRoot := dialect.From("aas_read.elements").Where(goqu.C("submodel_id").Eq(goqu.I("headers.id"))).
		Limit(maxElements + 1)
	query := orderedElementRows(dialect.From(headers.As("headers")).
		CrossJoin(goqu.Lateral(perRoot).As("elements")))

	bySubmodel := make(map[string][]Element, len(items))
	err := readElementRows(ctx, tx, query, func(element Element) error {
		if len(bySubmodel[element.SubmodelID]) == maxElements {
			return ErrTooLarge
		}
		bySubmodel[element.SubmodelID] = append(bySubmodel[element.SubmodelID], element)
		return nil
	})
	if err != nil {
		return err
	}
	for index := range items {
		item := &items[index]
		item.Elements, err = buildHierarchy(item.authID, bySubmodel[item.ID])
		if err != nil {
			return err
		}
	}
	return nil
}

// GetSubmodel builds a hierarchy entirely from protected-view rows.
func (s *Store) GetSubmodel(ctx context.Context, id string) (Submodel, error) {
	item := Submodel{ModelType: "Submodel", Elements: []*Node{}}
	err := s.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		item, err = selectSubmodelHeader(ctx, tx, id)
		if err != nil {
			return err
		}
		return loadSubmodelTree(ctx, tx, &item)
	})
	return item, err
}

func selectSubmodelHeader(ctx context.Context, tx *sql.Tx, id string) (Submodel, error) {
	item := Submodel{ModelType: "Submodel", Elements: []*Node{}}
	query, args, err := dialect.From("aas_read.submodels").
		Select("auth_id", "id", "id_short").Where(goqu.Ex{"id": id}).Prepared(true).ToSQL()
	if err != nil {
		return item, fmt.Errorf("RLS-PV-GET-QUERY: %w", err)
	}
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&item.authID, &item.ID, &item.IDShort); err == sql.ErrNoRows {
		return item, ErrNotFound
	}
	if err != nil {
		return item, fmt.Errorf("RLS-PV-GET-EXECUTE: %w", err)
	}
	return item, nil
}

func loadSubmodelTree(ctx context.Context, tx *sql.Tx, item *Submodel) error {
	elements, err := selectElements(ctx, tx, Filter{SubmodelID: item.ID})
	if err != nil {
		return err
	}
	item.Elements, err = buildHierarchy(item.authID, elements)
	return err
}

// GetElement selects one authorized path and its visible descendants.
func (s *Store) GetElement(ctx context.Context, id, path string) (*Node, error) {
	var result *Node
	err := s.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if path == "" || len(path) > 2048 || strings.Count(path, ".") >= 32 {
			if _, err := selectSubmodelHeader(ctx, tx, id); err != nil {
				return err
			}
			return errBadRequest
		}
		elements, err := collectElements(ctx, tx, elementSubtreeQuery(id, path))
		if err != nil {
			return err
		}
		if len(elements) == 0 {
			return ErrNotFound
		}
		root := elements[0]
		node := elementNode(root)
		if node.ModelType == "SubmodelElementCollection" {
			node.Value, err = buildHierarchy(root.AuthID, elements[1:])
		}
		result = node
		return err
	})
	return result, err
}

func elementSubtreeQuery(id, path string) *goqu.SelectDataset {
	scoped := elementColumns(filteredElements(Filter{SubmodelID: id})).SelectAppend("idshort_path")
	target := scoped.Where(goqu.C("idshort_path").Eq(path))
	targetCollection := dialect.From("target").Select("auth_id").
		Where(goqu.C("model_type").Eq(int(types.ModelTypeSubmodelElementCollection)))
	// Under bytewise ordering, [path+".", path+"/") contains exactly the dot descendants.
	key := goqu.C("idshort_path").Collate(goqu.C("C"))
	descendants := scoped.Where(key.Gte(path+"."), key.Lt(path+"/"), goqu.Exists(targetCollection))
	rootAndChildren := dialect.From("target").UnionAll(descendants)
	bounded := dialect.From(rootAndChildren.As("subtree")).Limit(maxElements + 1)
	return orderedElementRows(dialect.From(bounded.As("bounded")).With("target", target).
		Order(goqu.L("?", goqu.C("idshort_path").Eq(path)).Desc()))
}

// QueryElements applies caller filters to the protected representation.
func (s *Store) QueryElements(ctx context.Context, filter Filter) ([]Element, error) {
	result := make([]Element, 0)
	err := s.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := selectSubmodelHeader(ctx, tx, filter.SubmodelID); err != nil {
			return err
		}
		var err error
		result, err = selectElements(ctx, tx, filter)
		return err
	})
	return result, err
}

// CountElements counts the same protected rows used by QueryElements.
func (s *Store) CountElements(ctx context.Context, filter Filter) (int64, error) {
	var count int64
	err := s.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := selectSubmodelHeader(ctx, tx, filter.SubmodelID); err != nil {
			return err
		}
		query, args, err := filteredElements(filter).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
		if err != nil {
			return fmt.Errorf("RLS-PV-COUNT-QUERY: %w", err)
		}
		if err = tx.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
			return fmt.Errorf("RLS-PV-COUNT-EXECUTE: %w", err)
		}
		return nil
	})
	return count, err
}

func filteredElements(filter Filter) *goqu.SelectDataset {
	query := dialect.From("aas_read.elements")
	if filter.SubmodelID != "" {
		query = query.Where(goqu.C("submodel_id").Eq(filter.SubmodelID))
	}
	if filter.IDShort != "" {
		query = query.Where(goqu.C("id_short").Eq(filter.IDShort))
	}
	if filter.MinValue != nil {
		query = query.Where(goqu.C("value_num").Gte(*filter.MinValue))
	}
	return query
}

func selectElements(ctx context.Context, tx *sql.Tx, filter Filter) ([]Element, error) {
	return collectElements(ctx, tx, orderedElementRows(filteredElements(filter)).Limit(maxElements+1))
}

func orderedElementRows(query *goqu.SelectDataset) *goqu.SelectDataset {
	return elementColumns(query).OrderAppend(goqu.C("idshort_path").Asc(), goqu.C("auth_id").Asc())
}

func elementColumns(query *goqu.SelectDataset) *goqu.SelectDataset {
	return query.Select("auth_id", "submodel_id", "parent_auth_id", "id_short", "model_type", "value_type", "value")
}

func collectElements(ctx context.Context, tx *sql.Tx, query *goqu.SelectDataset) ([]Element, error) {
	elements := make([]Element, 0)
	err := readElementRows(ctx, tx, query, func(element Element) error {
		if len(elements) == maxElements {
			return ErrTooLarge
		}
		elements = append(elements, element)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return elements, nil
}

func readElementRows(ctx context.Context, tx *sql.Tx, dataset *goqu.SelectDataset, visit func(Element) error) error {
	query, args, err := dataset.Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("RLS-PV-ELEMENTS-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, query, args...) // #nosec G701 -- prepared GOQU dataset binds all caller-supplied values.
	if err != nil {
		return fmt.Errorf("RLS-PV-ELEMENTS-EXECUTE: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		element, err := scanElement(rows)
		if err != nil {
			return err
		}
		if err = visit(element); err != nil {
			return err
		}
	}
	return wrapRowsError(rows.Err())
}

func scanElement(rows *sql.Rows) (Element, error) {
	var element Element
	var modelType int
	var valueType sql.NullInt64
	if err := rows.Scan(&element.AuthID, &element.SubmodelID, &element.ParentAuthID,
		&element.IDShort, &modelType, &valueType, &element.Value); err != nil {
		return element, fmt.Errorf("RLS-PV-ELEMENTS-SCAN: %w", err)
	}
	var ok bool
	element.ModelType, ok = stringification.ModelTypeToString(types.ModelType(modelType))
	if !ok {
		return element, fmt.Errorf("RLS-PV-ELEMENTS-MODELTYPE invalid model type")
	}
	if valueType.Valid {
		element.ValueType, ok = stringification.DataTypeDefXSDToString(types.DataTypeDefXSD(valueType.Int64))
		if !ok {
			return element, fmt.Errorf("RLS-PV-ELEMENTS-VALUETYPE invalid value type")
		}
	}
	return element, nil
}

func wrapRowsError(err error) error {
	if err != nil {
		return fmt.Errorf("RLS-PV-READ-ROWS: %w", err)
	}
	return nil
}

func buildHierarchy(root string, elements []Element) ([]*Node, error) {
	result := make([]*Node, 0)
	nodes := make(map[string]*Node, len(elements))
	for _, element := range elements {
		nodes[element.AuthID] = elementNode(element)
	}
	for _, element := range elements {
		node := nodes[element.AuthID]
		if element.ParentAuthID == root {
			result = append(result, node)
			continue
		}
		parent := nodes[element.ParentAuthID]
		if parent == nil || parent.ModelType != "SubmodelElementCollection" {
			return nil, fmt.Errorf("RLS-PV-TREE-PARENT missing supported parent")
		}
		parent.Value = append(parent.Value.([]*Node), node)
	}
	return result, nil
}

func elementNode(element Element) *Node {
	node := &Node{ModelType: element.ModelType, IDShort: element.IDShort, ValueType: element.ValueType}
	if element.ModelType == "SubmodelElementCollection" {
		node.Value = []*Node{}
	} else if element.Value != nil {
		node.Value = *element.Value
	}
	return node
}
