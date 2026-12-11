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
	"errors"
	"strings"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/jackc/pgx/v5/pgconn"
)

// ReadProtectedElement loads the authorized addressed element in one consistent snapshot.
func ReadProtectedElement(ctx context.Context, tx *sql.Tx, identifier, path, level string) (types.ISubmodelElement, error) {
	if tx == nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDPROPERTY-NILTX protected transaction required")
	}
	if identifier == "" || path == "" {
		return nil, common.NewErrBadRequest("SMREPO-PROTECTEDPROPERTY-TARGET identifier and idShort path are required")
	}
	ds := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.read_element", identifier, path, level == "core")).
		Select("slot", "parent_slot", "ordinal", "model_kind")
	element, err := readProjectedElement(ctx, tx, identifier, path, ds)
	if err == nil {
		if op, ok := auth.OperationFromContext(ctx); ok && strings.HasSuffix(op.Path, "/$value") {
			initializeValueOnlyContainers(element)
		}
	}
	return element, err
}

// Ensure value-only serialization can distinguish an empty container.
func initializeValueOnlyContainers(element types.ISubmodelElement) {
	container, ok := element.(interface {
		Value() []types.ISubmodelElement
		SetValue([]types.ISubmodelElement)
	})
	if !ok {
		return
	}
	if container.Value() == nil {
		container.SetValue([]types.ISubmodelElement{})
	}
	for _, child := range container.Value() {
		initializeValueOnlyContainers(child)
	}
}

func readProjectedElement(ctx context.Context, tx *sql.Tx, identifier, path string, ds *goqu.SelectDataset) (types.ISubmodelElement, error) {
	statement, args, err := ds.SelectAppend("id_short", "category", "description", "display_name", "embedded_specifications", "supplemental_semantic_ids",
		"extensions", "qualifiers", "property_value_type", "property_value", "property_value_id", "semantic_payload", "submodel_revision", "type_metadata").Prepared(true).ToSQL()
	if err != nil {
		return nil, common.NewInternalServerError("SMREPO-PROTECTEDREAD-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, protectedReadError(err)
	}
	defer func() { _ = rows.Close() }()
	element, revision, err := hydrateProjectedElement(rows, identifier, path)
	if err != nil {
		return nil, err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, identifier), revision)
	return element, nil
}

func hydrateProjectedElement(rows *sql.Rows, identifier, path string) (types.ISubmodelElement, int64, error) {
	var revision int64
	scanner := newProjectedRowScanner(&revision, true)
	var root types.ISubmodelElement
	parents := make(map[int64]*loadedSMENode)
	children := make(map[int64][]*loadedSMENode)
	for rows.Next() {
		item, err := scanner.scan(rows)
		if err != nil {
			return nil, 0, protectedReadError(err)
		}
		node, _, err := buildLoadedSubmodelElementNode(item, "SMREPO-GETSMEBYPATH")
		if err != nil {
			return nil, 0, err
		}
		switch node.element.ModelType() {
		case types.ModelTypeSubmodelElementCollection, types.ModelTypeSubmodelElementList, types.ModelTypeAnnotatedRelationshipElement:
			parents[node.id] = node
		}
		switch {
		case node.parentID.Valid:
			children[node.parentID.Int64] = append(children[node.parentID.Int64], node)
		case root == nil:
			root = node.element
		default:
			return nil, 0, common.NewInternalServerError("SMREPO-PROTECTEDREAD-ROOTS unexpected second projected root")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, protectedReadError(err)
	}
	if root == nil {
		return nil, 0, common.NewErrNotFound("SubmodelElement with idShort or path '" + path + "' not found in submodel '" + identifier + "'")
	}
	for parentID := range children {
		if parents[parentID] == nil {
			return nil, 0, common.NewInternalServerError("SMREPO-PROTECTEDREAD-PARENT projected children require a visible collection")
		}
	}
	attachLoadedSubmodelElementChildren(children, parents)
	return root, revision, nil
}

type projectedRowScanner struct {
	item                                                                        loadedSMERow
	description, displayName, specifications, supplemental, extensions, valueID []byte
	valueType                                                                   sql.NullInt64
	value                                                                       *string
	elementPayload                                                              []byte
	columns                                                                     []any
}

func newProjectedRowScanner(last *int64, withElementPayload bool) *projectedRowScanner {
	s := &projectedRowScanner{item: loadedSMERow{valueVisible: true}}
	row := &s.item.row
	s.columns = []any{&row.DbID, &row.ParentID, &row.Position, &row.ModelType, &row.IDShort, &row.Category,
		&s.description, &s.displayName, &s.specifications, &s.supplemental, &s.extensions, &s.item.qualifiers,
		&s.valueType, &s.value, &s.valueID, &s.item.semanticPayload, last}
	if withElementPayload {
		s.columns = append(s.columns, &s.elementPayload)
	}
	return s
}

func (s *projectedRowScanner) scan(rows *sql.Rows) (loadedSMERow, error) {
	if err := rows.Scan(s.columns...); err != nil {
		return loadedSMERow{}, err
	}
	return s.element(), nil
}

func (s *projectedRowScanner) element() loadedSMERow {
	row := &s.item.row
	row.Value = bytesToRawMessagePtr(s.elementPayload)
	row.Descriptions = bytesToRawMessagePtr(s.description)
	row.DisplayNames = bytesToRawMessagePtr(s.displayName)
	row.EmbeddedDataSpecifications = bytesToRawMessagePtr(s.specifications)
	row.SupplementalSemanticIDs = bytesToRawMessagePtr(s.supplemental)
	row.Extensions = bytesToRawMessagePtr(s.extensions)
	row.PropertyValue = nil
	if s.valueType.Valid {
		valueID := json.RawMessage(s.valueID)
		if len(valueID) == 0 {
			valueID = json.RawMessage(`[]`)
		}
		row.PropertyValue = &model.PropertyValueRow{Value: s.value, ValueType: s.valueType.Int64, ValueID: valueID, ValueIDReferred: json.RawMessage(`[]`)}
	}
	return s.item
}

func protectedReadError(err error) error {
	var failed *pgconn.PgError
	if errors.As(err, &failed) && failed.Code == "42501" && failed.Message == "ENFORCEMENT-ELEMENT-RELATIONSHIP" {
		return auth.ErrElementRelationshipDenied
	}
	switch dbpolicy.LinkedProjectionDisposition(err) {
	case dbpolicy.LinkedShellHidden, dbpolicy.LinkedReferenceAbsent, dbpolicy.LinkedInvalidPathLevel, dbpolicy.LinkedInvalidExtent:
		return err
	}
	if common.IsPostgresErrorCode(err, "0A000") {
		return common.NewErrServiceUnavailable("SMREPO-PROTECTEDREAD-UNSUPPORTED requested element representation is not qualified")
	}
	return common.NewInternalServerError("SMREPO-PROTECTEDREAD-READ " + err.Error())
}
