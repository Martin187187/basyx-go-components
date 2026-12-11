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
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	elements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
)

// GetFullSubmodelPage reads the public full representations with the request's original selectors.
func (s *SubmodelDatabase) GetFullSubmodelPage(ctx context.Context, limit int32, cursor, name string, semantic types.IReference, created, updated time.Time, level string, includeBlob bool) ([]types.ISubmodel, string, error) {
	if s.protectedReader == nil {
		return s.GetSubmodelsWithElementsByListFilters(ctx, limit, cursor, "", "", created, updated, level, includeBlob)
	}
	options := dbpolicy.SubmodelPageOptions{
		IDShort: name, SemanticID: semantic, Level: level, WithBlobValue: includeBlob, CreatedFrom: created, UpdatedFrom: updated,
	}
	return readProtectedFullPage(ctx, func(read fullPageProjection) error {
		return s.protectedReader.ReadSubmodelPage(ctx, s.db, limit, cursor, options, read)
	})
}

// GetProtectedFullSubmodelQuery reads matching complete Submodels in the signed READ snapshot.
func (s *SubmodelDatabase) GetProtectedFullSubmodelQuery(ctx context.Context, limit int32, cursor string, query grammar.Query) ([]types.ISubmodel, string, error) {
	return readProtectedFullPage(ctx, func(read fullPageProjection) error {
		return s.protectedReader.ReadSubmodelFullQuery(ctx, s.db, limit, cursor, query, read)
	})
}

type fullPageProjection func(*sql.Tx, string, string) error

func readProtectedFullPage(ctx context.Context, signedRead func(fullPageProjection) error) ([]types.ISubmodel, string, error) {
	var models []types.ISubmodel
	var next string
	err := signedRead(func(tx *sql.Tx, body, signature string) error {
		var err error
		models, next, err = elements.ReadProjectedFullPage(ctx, tx, body, signature, decodeProjectedSubmodelHeader)
		return err
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("SMREPO-FULLPAGE-PROJECTION unqualified policy or element representation")
	}
	if err != nil {
		return nil, "", err
	}
	return models, next, nil
}

// GetSubmodelMetadataPage loads root metadata in the authorized list order.
func (s *SubmodelDatabase) GetSubmodelMetadataPage(ctx context.Context, limit int32, cursor, name string, semantic types.IReference) ([]types.ISubmodel, string, error) {
	if s.protectedReader == nil {
		return s.GetSubmodelsByListFilters(ctx, limit, cursor, "", "", time.Time{}, time.Time{})
	}
	var models []types.ISubmodel
	var next string
	err := s.protectedReader.ReadSubmodelMetadataPage(ctx, s.db, limit, cursor, name, semantic, func(tx *sql.Tx) error {
		var err error
		models, next, err = readPageHeaders(ctx, tx)
		return err
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("SMREPO-METADATAPAGE-PROJECTION unqualified policy or reference representation")
	}
	if err != nil {
		return nil, "", err
	}
	return models, next, nil
}

func readPageHeaders(ctx context.Context, tx *sql.Tx) ([]types.ISubmodel, string, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_page_headers")).
		Select("identifier", "id_short", "category", "kind", "description", "display_name", "administration", "embedded_specifications", "supplemental_semantic_ids", "extensions", "qualifiers", "semantic_id", "continuation").ToSQL()
	if err != nil {
		return nil, "", common.NewInternalServerError("SMREPO-FULLPAGE-HEADERQUERY " + err.Error())
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()
	var list []types.ISubmodel
	var next string
	for rows.Next() {
		var continuation sql.NullBool
		sm, err := scanSubmodelMetadataRow(rows, &continuation)
		if err != nil {
			return nil, "", err
		}
		if continuation.Bool {
			next = sm.ID()
		} else {
			list = append(list, sm)
		}
	}
	return list, next, rows.Err()
}

func decodeProjectedSubmodelHeader(header elements.ProjectedSubmodelHeader) (types.ISubmodel, error) {
	row := submodelMetadataRow{
		Identifier: &header.Identifier, IDShort: projectedHeaderText(header.IDShort), Category: projectedHeaderText(header.Category),
		Kind: header.Kind, Description: projectedHeaderPayload(header.Description), DisplayName: projectedHeaderPayload(header.DisplayName),
		Administration: projectedHeaderPayload(header.Administration), Specifications: projectedHeaderPayload(header.Specifications),
		Supplemental: projectedHeaderPayload(header.Supplemental), Extensions: projectedHeaderPayload(header.Extensions),
		Qualifiers: projectedHeaderPayload(header.Qualifiers), SemanticID: projectedHeaderPayload(header.SemanticID),
	}
	return row.model()
}

func projectedHeaderText(value sql.NullString) *string {
	if value.Valid {
		return &value.String
	}
	return nil
}

func projectedHeaderPayload(value []byte) metadataPayload {
	if string(value) == "null" {
		return nil
	}
	return value
}

func decodePageHeader(raw []byte) (types.ISubmodel, string, error) {
	var header submodelMetadataRow
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, "", common.NewInternalServerError("SMREPO-FULLPAGE-HEADER " + err.Error())
	}
	if header.Continuation != "" {
		return nil, header.Continuation, nil
	}
	if header.Identifier == nil {
		return nil, "", common.NewInternalServerError("SMREPO-FULLPAGE-IDENTIFIER missing header identifier")
	}
	model, err := header.model()
	return model, "", err
}

// DecodeLinkedMetadata decodes the same projected header used by Submodel pages.
func DecodeLinkedMetadata(raw []byte, target string) (types.ISubmodel, error) {
	sm, _, err := decodePageHeader(raw)
	if err != nil {
		return nil, err
	}
	if sm == nil || sm.ID() != target {
		return nil, common.NewInternalServerError("SMREPO-LINKEDMETADATA-IDENTIFIER unexpected projected Submodel")
	}
	return sm, nil
}
