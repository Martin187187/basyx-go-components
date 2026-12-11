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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/doug-martin/goqu/v9/exp"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
)

// ReadProtectedElementMetadataPage returns service metadata from authorized columns.
func ReadProtectedElementMetadataPage(ctx context.Context, tx *sql.Tx, id string) ([]map[string]any, string, error) {
	source := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_metadata_page"))
	return readProtectedMetadata(ctx, tx, id, source, goqu.C("page_slot"), goqu.C("continuation"))
}

// ReadProtectedElementMetadata returns only fields of the addressed element's metadata.
func ReadProtectedElementMetadata(ctx context.Context, tx *sql.Tx, id, path string) (map[string]any, error) {
	source := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element", id, path, false))
	result, _, err := readProtectedMetadata(ctx, tx, id, source, goqu.C("slot"), goqu.Cast(goqu.V(nil), "text"))
	if common.IsErrNotFound(err) {
		return nil, common.NewErrNotFound("SubmodelElement with idShort or path '" + path + "' not found in submodel '" + id + "'")
	}
	if err != nil {
		return nil, err
	}
	if len(result) != 1 {
		return nil, common.NewInternalServerError("SMREPO-SMEMETADATA-PROJECTION expected one addressed element")
	}
	return result[0], nil
}

func readProtectedMetadata(ctx context.Context, tx *sql.Tx, id string, source *goqu.SelectDataset, slot exp.IdentifierExpression, continuation any) ([]map[string]any, string, error) {
	q, args, err := source.
		Select(slot, goqu.COALESCE(goqu.C("model_kind"), 0), "id_short", "category", "description", "display_name", "embedded_specifications",
			"supplemental_semantic_ids", "extensions", "qualifiers", "property_value_type", "semantic_payload", "type_metadata", continuation, "submodel_revision").
		Order(slot.Asc()).Prepared(true).ToSQL()
	if err != nil {
		return nil, "", common.NewInternalServerError("SMREPO-SMEMETAPAGE-QUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", protectedReadError(err)
	}
	defer func() { _ = rows.Close() }()
	return readMetadataPageRows(ctx, rows, id)
}

func readMetadataPageRows(ctx context.Context, rows *sql.Rows, id string) ([]map[string]any, string, error) {
	var revision sql.NullInt64
	var after sql.NullString
	var next string
	var result []map[string]any
	s := projectedRowScanner{item: loadedSMERow{valueVisible: true}}
	r := &s.item.row
	s.columns = []any{&r.DbID, &r.ModelType, &r.IDShort, &r.Category, &s.description, &s.displayName, &s.specifications,
		&s.supplemental, &s.extensions, &s.item.qualifiers, &s.valueType, &s.item.semanticPayload, &s.elementPayload, &after, &revision}
	for rows.Next() {
		item, err := s.scan(rows)
		if err != nil {
			return nil, "", protectedReadError(err)
		}
		if item.row.DbID.Int64 == 0 {
			continue
		}
		metadata, err := renderPageMetadata(item)
		if err != nil {
			return nil, "", err
		}
		result = append(result, metadata)
		if after.Valid {
			next = after.String
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", protectedReadError(err)
	}
	if !revision.Valid {
		return nil, "", common.NewErrNotFound(id)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, id), revision.Int64)
	return result, next, nil
}

func renderPageMetadata(item loadedSMERow) (map[string]any, error) {
	kind := types.ModelType(item.row.ModelType)
	var event *json.RawMessage
	switch kind {
	case types.ModelTypeBlob, types.ModelTypeFile, types.ModelTypeReferenceElement, types.ModelTypeRelationshipElement,
		types.ModelTypeAnnotatedRelationshipElement, types.ModelTypeEntity, types.ModelTypeOperation:
		empty := json.RawMessage(`{}`)
		item.row.Value = &empty
	case types.ModelTypeBasicEventElement:
		// Capability's SDK representation contains precisely the shared SubmodelElement metadata.
		// The concrete event metadata is projected separately without constructing an observed relationship.
		event = item.row.Value
		if event == nil {
			return nil, common.NewErrServiceUnavailable("SMREPO-SMEMETAPAGE-EVENT missing event metadata")
		}
		item.row.ModelType = int64(types.ModelTypeCapability)
	}
	node, _, err := buildLoadedSubmodelElementNode(item, "SMREPO-SMEMETAPAGE")
	if err != nil {
		return nil, err
	}
	metadata, err := common.SubmodelElementMetadata(node.element)
	if err != nil || event == nil {
		return metadata, err
	}
	var fields map[string]any
	if err = json.Unmarshal(*event, &fields); err != nil {
		return nil, common.NewInternalServerError("SMREPO-SMEMETAPAGE-EVENT " + err.Error())
	}
	metadata["modelType"] = "BasicEventElement"
	for field, value := range fields {
		switch field {
		case "direction", "state", "messageTopic", "lastUpdate", "minInterval", "maxInterval":
			metadata[field] = value
		default:
			return nil, common.NewErrServiceUnavailable("SMREPO-SMEMETAPAGE-EVENT unsupported event metadata field")
		}
	}
	return metadata, nil
}
