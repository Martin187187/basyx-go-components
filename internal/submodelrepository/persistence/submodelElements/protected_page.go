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

package submodelelements

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
)

type projectedContainer interface {
	SetValue([]types.ISubmodelElement)
}

type projectedForest struct {
	roots       []types.ISubmodelElement
	parents     map[int64]types.ISubmodelElement
	children    map[int64][]types.ISubmodelElement
	attachments map[*types.File]string
}

type pageHeaderDecoder func([]byte) (types.ISubmodel, string, error)

// ProjectedSubmodelHeader carries the authorized root fields from a full-page row.
type ProjectedSubmodelHeader struct {
	Identifier                  string
	IDShort, Category           sql.NullString
	Kind                        *types.ModellingKind
	Administration, Description []byte
	DisplayName, Specifications []byte
	Supplemental, Extensions    []byte
	Qualifiers, SemanticID      []byte
}

type projectedPage struct {
	models  []types.ISubmodel
	forests []projectedForest
	cursor  string
}

// ReadProjectedPageElements attaches elements to previously authorized point metadata.
func ReadProjectedPageElements(ctx context.Context, tx *sql.Tx, resources []types.ISubmodel) error {
	page := projectedPage{models: resources, forests: make([]projectedForest, len(resources))}
	return page.readElements(ctx, tx)
}

// ReadProjectedSerializationElements associates private File proofs with decoded model objects.
func ReadProjectedSerializationElements(ctx context.Context, tx *sql.Tx, submodel types.ISubmodel) (map[*types.File]string, error) {
	files := make(map[*types.File]string)
	page := projectedPage{models: []types.ISubmodel{submodel}, forests: []projectedForest{{attachments: files}}}
	if err := page.readElements(ctx, tx); err != nil {
		return nil, err
	}
	return files, nil
}

// ReadProjectedFullPage consumes authorized headers and elements in one ordered stream.
func ReadProjectedFullPage(ctx context.Context, tx *sql.Tx, body, signature string, decode func(ProjectedSubmodelHeader) (types.ISubmodel, error)) ([]types.ISubmodel, string, error) {
	columns := append(projectedPageColumns(), "root_identifier", "root_kind", "root_administration", "root_continuation")
	rows, err := projectedPageRows(ctx, tx, "read_submodel_page", []any{body, signature}, columns)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()

	page, err := readFullSubmodelRows(rows, decode)
	if err != nil {
		return nil, "", err
	}
	return page.models, page.cursor, nil
}

func readFullSubmodelRows(rows *sql.Rows, decode func(ProjectedSubmodelHeader) (types.ISubmodel, error)) (projectedPage, error) {
	var page projectedPage
	var slot int64
	var identifier sql.NullString
	var header ProjectedSubmodelHeader
	var continuation sql.NullBool
	scanner := newProjectedRowScanner(&slot, true)
	scanner.columns = append(scanner.columns, &identifier, &header.Kind, &header.Administration, &continuation)
	for rows.Next() {
		if err := rows.Scan(scanner.columns...); err != nil {
			return page, err
		}
		if err := page.addFullSubmodelRow(slot, scanner, &header, identifier, continuation.Bool, decode); err != nil {
			return page, err
		}
	}
	err := page.attach(rows.Err())
	return page, err
}

func (page *projectedPage) addFullSubmodelRow(slot int64, scanner *projectedRowScanner, header *ProjectedSubmodelHeader, identifier sql.NullString, continuation bool, decode func(ProjectedSubmodelHeader) (types.ISubmodel, error)) error {
	if scanner.item.row.DbID.Int64 > 0 {
		return page.addRow(slot, scanner.element(), nil, nil)
	}
	if page.cursor != "" || slot != int64(len(page.models))+1 || !identifier.Valid {
		return common.NewInternalServerError("SMREPO-FULLPAGE-HEADER unexpected header position or identifier")
	}
	if continuation {
		if identifier.String == "" {
			return common.NewInternalServerError("SMREPO-FULLPAGE-IDENTIFIER missing continuation identifier")
		}
		page.cursor = identifier.String
		return nil
	}
	header.Identifier = identifier.String
	header.IDShort, header.Category = scanner.item.row.IDShort, scanner.item.row.Category
	header.Description, header.DisplayName = scanner.description, scanner.displayName
	header.Specifications, header.Supplemental = scanner.specifications, scanner.supplemental
	header.Extensions, header.Qualifiers = scanner.extensions, scanner.item.qualifiers
	header.SemanticID = scanner.item.semanticPayload
	sm, err := decode(*header)
	if err != nil {
		return err
	}
	page.appendModel(sm)
	return nil
}

// ReadProtectedFullElementPage reads the authorized top-level elements and their projected descendants.
func ReadProtectedFullElementPage(ctx context.Context, tx *sql.Tx, id string) ([]types.ISubmodelElement, string, error) {
	columns := append(projectedPageColumns(), "continuation", "submodel_revision")
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_full_page")).
		Select(columns...).Order(goqu.C("owner_slot").Asc(), goqu.C("ordinal").Asc()).ToSQL()
	if err != nil {
		return nil, "", common.NewInternalServerError("SMREPO-SMEFULLPAGE-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", protectedReadError(err)
	}
	defer func() { _ = rows.Close() }()
	return readTopElementTrees(ctx, rows, id)
}

func readTopElementTrees(ctx context.Context, rows *sql.Rows, id string) ([]types.ISubmodelElement, string, error) {
	var ownerSlot int64
	var continuation sql.NullString
	var revision sql.NullInt64
	var pageRevision sql.NullInt64
	var next string
	var forest projectedForest
	scanner := newProjectedRowScanner(&ownerSlot, true)
	scanner.columns = append(scanner.columns, &continuation, &revision)
	for rows.Next() {
		item, err := scanner.scan(rows)
		if err != nil {
			return nil, "", protectedReadError(err)
		}
		if ownerSlot == 0 {
			pageRevision, next = revision, continuation.String
			continue
		}
		if err = forest.add(item); err != nil {
			return nil, "", err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", protectedReadError(err)
	}
	if !pageRevision.Valid {
		return nil, "", common.NewErrNotFound(id)
	}
	if err := forest.attachChildren(); err != nil {
		return nil, "", err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), pageRevision.Int64)
	return forest.roots, next, nil
}

func projectedPageColumns() []any {
	return []any{"slot", "parent_slot", "ordinal", "model_kind", "id_short", "category", "description", "display_name", "embedded_specifications",
		"supplemental_semantic_ids", "extensions", "qualifiers", "property_value_type", "property_value", "property_value_id", "semantic_payload", "owner_slot", "element_payload"}
}

func (page *projectedPage) readElements(ctx context.Context, tx *sql.Tx) error {
	rows, err := projectedPageRows(ctx, tx, "read_submodel_page_elements", nil, projectedPageColumns())
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var slot int64
	var header []byte
	return page.consume(rows, newProjectedRowScanner(&slot, true), &slot, &header, nil)
}

func projectedPageRows(ctx context.Context, tx *sql.Tx, fn string, fnArgs, columns []any) (*sql.Rows, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement."+fn, fnArgs...)).
		Select(columns...).Order(goqu.C("owner_slot").Asc(), goqu.C("ordinal").Asc()).Prepared(true).ToSQL()
	if err != nil {
		return nil, common.NewInternalServerError("SMREPO-FULLPAGE-ELEMENTQUERY " + err.Error())
	}
	return tx.QueryContext(ctx, query, args...)
}

// ReadProjectedDPPSections decodes typed sections after the signed passport status row.
func ReadProjectedDPPSections(rows *sql.Rows, statusColumns int, decode func([]byte) (types.ISubmodel, error)) ([]types.ISubmodel, error) {
	var page projectedPage
	var slot int64
	var header []byte
	var unused any
	scanner := newProjectedRowScanner(&slot, true)
	columns := make([]any, statusColumns, statusColumns+len(scanner.columns)+1)
	for i := range columns {
		columns[i] = &unused
	}
	scanner.columns = append(columns, scanner.columns...)
	scanner.columns = append(scanner.columns, &header)
	err := page.consume(rows, scanner, &slot, &header, func(document []byte) (types.ISubmodel, string, error) {
		model, err := decode(document)
		return model, "", err
	})
	if err != nil {
		return nil, err
	}
	if len(page.models) < 1 || len(page.models) > 2 {
		return nil, fmt.Errorf("DPP-READBYID-SECTIONS expected one or two authorized content members")
	}
	return page.models, nil
}

func (page *projectedPage) consume(rows *sql.Rows, scanner *projectedRowScanner, slot *int64, header *[]byte, decode pageHeaderDecoder) error {
	for rows.Next() {
		item, err := scanner.scan(rows)
		if err != nil {
			return err
		}
		if err := page.addRow(*slot, item, *header, decode); err != nil {
			return err
		}
	}
	return page.attach(rows.Err())
}

func (page *projectedPage) attach(err error) error {
	if err != nil {
		return err
	}
	for i := range page.forests {
		if err := page.forests[i].attach(page.models[i]); err != nil {
			return err
		}
	}
	return nil
}

func (page *projectedPage) addRow(slot int64, item loadedSMERow, header []byte, decode pageHeaderDecoder) error {
	if page.cursor != "" {
		return common.NewInternalServerError("SMREPO-FULLPAGE-CURSOR unexpected row after continuation")
	}
	if header == nil {
		if slot < 1 || slot > int64(len(page.models)) {
			return common.NewInternalServerError("SMREPO-FULLPAGE-OWNER unexpected element owner")
		}
		return page.forests[slot-1].add(item)
	}
	if decode == nil || slot != int64(len(page.models))+1 {
		return common.NewInternalServerError("SMREPO-FULLPAGE-HEADER unexpected header position")
	}
	model, next, err := decode(header)
	if err != nil {
		return err
	}
	if model != nil {
		page.appendModel(model)
	}
	page.cursor = next
	return nil
}

func (page *projectedPage) appendModel(model types.ISubmodel) {
	page.models = append(page.models, model)
	page.forests = append(page.forests, projectedForest{})
}

func (f *projectedForest) add(item loadedSMERow) error {
	proof, err := extractSerializationAttachment(&item, f.attachments != nil)
	if err != nil {
		return err
	}
	node, _, err := buildLoadedSubmodelElementNode(item, "SMREPO-FULLPAGE-ELEMENT")
	if err != nil {
		return err
	}
	if proof != "" {
		file, ok := node.element.(*types.File)
		if !ok {
			return common.NewInternalServerError("SMREPO-SERIALIZATION-WITNESSMODEL expected File")
		}
		f.attachments[file] = proof
	}
	if _, ok := node.element.(projectedContainer); ok || node.element.ModelType() == types.ModelTypeAnnotatedRelationshipElement {
		if f.parents == nil {
			f.parents = make(map[int64]types.ISubmodelElement)
		}
		f.parents[node.id] = node.element
	}
	if node.parentID.Valid {
		if f.children == nil {
			f.children = make(map[int64][]types.ISubmodelElement)
		}
		f.children[node.parentID.Int64] = append(f.children[node.parentID.Int64], node.element)
	} else {
		f.roots = append(f.roots, node.element)
	}
	return nil
}

func extractSerializationAttachment(item *loadedSMERow, enabled bool) (string, error) {
	if !enabled || item.row.ModelType != int64(types.ModelTypeFile) || item.row.Value == nil {
		return "", nil
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(*item.row.Value, &data); err != nil {
		return "", fmt.Errorf("SMREPO-SERIALIZATION-FILE: %w", err)
	}
	proofValue, ok := data["serializationAttachment"]
	if !ok {
		return "", nil
	}
	var proof string
	if err := json.Unmarshal(proofValue, &proof); err != nil {
		return "", fmt.Errorf("SMREPO-SERIALIZATION-WITNESS: %w", err)
	}
	delete(data, "serializationAttachment")
	clean, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("SMREPO-SERIALIZATION-METADATA: %w", err)
	}
	payload := json.RawMessage(clean)
	item.row.Value = &payload
	return proof, nil
}

func (f *projectedForest) attach(resource types.ISubmodel) error {
	if err := f.attachChildren(); err != nil {
		return err
	}
	resource.SetSubmodelElements(f.roots)
	return nil
}

func (f *projectedForest) attachChildren() error {
	for slot, children := range f.children {
		switch parent := f.parents[slot].(type) {
		case projectedContainer:
			parent.SetValue(children)
		case types.IAnnotatedRelationshipElement:
			annotations := make([]types.IDataElement, len(children))
			for index, child := range children {
				annotations[index] = child
			}
			parent.SetAnnotations(annotations)
		default:
			return common.NewInternalServerError("SMREPO-FULLPAGE-PARENT projected children require a visible container")
		}
	}
	return nil
}
