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
// Author: Martin Stemmer ( Fraunhofer IESE )

package smregistrypostgresql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
)

func (p *PostgreSQLSMDatabase) listProtectedDescriptors(ctx context.Context, limit int32, cursor string, createdFrom, updatedFrom time.Time) ([]model.SubmodelDescriptor, string, error) {
	descriptors := make([]model.SubmodelDescriptor, 0)
	next, err := p.protectedReader.ReadSubmodelDescriptorPage(ctx, p.writerDB, limit, cursor, createdFrom, updatedFrom, func(raw []byte) error {
		descriptor, err := model.DecodeStoredSubmodelDescriptor(raw)
		if err != nil {
			return fmt.Errorf("SMREG-LISTSMDESC-DECODE: %w", err)
		}
		descriptors = append(descriptors, descriptor)
		return nil
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("SMREG-LISTSMDESC-PROJECTION unqualified descriptor representation")
	}
	return descriptors, next, err
}

func (p *PostgreSQLSMDatabase) readProtectedDescriptor(ctx context.Context, identifier string) (model.SubmodelDescriptor, error) {
	var result model.SubmodelDescriptor
	var revision int64
	err := p.protectedReader.ReadSubmodelDescriptor(ctx, p.writerDB, identifier, func(tx *sql.Tx) error {
		ds := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_submodel_descriptor")).Select("metadata", "resource_revision", "interface", "href", "protocol", "subprotocol", "sub_body", "sub_encoding", "versions", "attributes")
		query, args, e := ds.ToSQL()
		if e != nil {
			return fmt.Errorf("SMREG-GETSMDESC-BUILD: %w", e)
		}
		rows, e := tx.QueryContext(ctx, query, args...)
		if e != nil {
			return e
		}
		defer func() { _ = rows.Close() }()
		result, revision, e = scanDescriptorRows(rows)
		return e
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return model.SubmodelDescriptor{}, common.NewErrNotFound("Submodel Descriptor not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return model.SubmodelDescriptor{}, common.NewErrServiceUnavailable("SMREG-GETSMDESC-PROJECTION unqualified descriptor representation")
	case err != nil:
		return model.SubmodelDescriptor{}, fmt.Errorf("SMREG-GETSMDESC-READ: %w", err)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodelDescriptor, identifier), revision)
	return result, nil
}

func scanDescriptorRows(rows *sql.Rows) (model.SubmodelDescriptor, int64, error) {
	var result model.SubmodelDescriptor
	var revision int64
	for rows.Next() {
		var raw, versions, attrs []byte
		var rowRevision int64
		var endpoint model.Endpoint
		protocol := &endpoint.ProtocolInformation
		if err := rows.Scan(&raw, &rowRevision, &endpoint.Interface, &protocol.Href, &protocol.EndpointProtocol, &protocol.Subprotocol, &protocol.SubprotocolBody, &protocol.SubprotocolBodyEncoding, &versions, &attrs); err != nil {
			return result, 0, err
		}
		if raw != nil {
			var err error
			result, err = model.DecodeStoredSubmodelDescriptor(raw)
			if err != nil {
				return result, 0, fmt.Errorf("SMREG-GETSMDESC-METADATA: %w", err)
			}
			revision = rowRevision
			continue
		}
		if err := decodeEndpointArrays(protocol, versions, attrs); err != nil {
			return result, 0, err
		}
		result.Endpoints = append(result.Endpoints, endpoint)
	}
	if err := rows.Err(); err != nil {
		return result, 0, err
	}
	if result.Id == "" {
		return result, 0, sql.ErrNoRows
	}
	return result, revision, nil
}

func decodeEndpointArrays(protocol *model.ProtocolInformation, versions, attrs []byte) error {
	if len(versions) > 0 {
		if err := json.Unmarshal(versions, &protocol.EndpointProtocolVersion); err != nil {
			return fmt.Errorf("SMREG-GETSMDESC-VERSIONS: %w", err)
		}
	}
	if len(attrs) > 0 {
		if err := json.Unmarshal(attrs, &protocol.SecurityAttributes); err != nil {
			return fmt.Errorf("SMREG-GETSMDESC-ATTRIBUTES: %w", err)
		}
	}
	return nil
}
