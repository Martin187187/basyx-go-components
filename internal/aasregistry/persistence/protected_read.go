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

// Package aasregistrydatabase provides a PostgreSQL-backed persistence layer
// for the AAS Registry. It offers creation, retrieval, listing, replacement,
// and deletion of Asset Administration Shell (AAS) descriptors and their
// related entities (endpoints, specific asset IDs, extensions, and submodel
// descriptors). The package uses goqu to build SQL and database/sql for query
// execution, and applies cursor-based pagination where appropriate.
// Author: Martin Stemmer ( Fraunhofer IESE )
package aasregistrydatabase

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

func (p *PostgreSQLAASRegistryDatabase) readProtectedDescriptor(ctx context.Context, identifier string) (model.AssetAdministrationShellDescriptor, error) {
	var result model.AssetAdministrationShellDescriptor
	document, revision, err := p.protectedReader.ReadShellDescriptor(ctx, p.writerDB, identifier, descriptors.IncludeAASDescriptorCreatedAt(ctx))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return result, common.NewErrNotFound("AAS Descriptor not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return result, common.NewErrServiceUnavailable("AASREG-GETDESC-PROJECTION unsupported descriptor representation")
	case err != nil:
		return result, fmt.Errorf("AASREG-GETDESC-READ: %w", err)
	}
	if err := result.UnmarshalJSON(document); err != nil {
		return result, fmt.Errorf("AASREG-GETDESC-DECODE: %w", err)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAASDescriptor, identifier), revision)
	return result, nil
}

// ProtectedDescriptorPage uses the scope-bound reader for the complete selected page.
func (p *PostgreSQLAASRegistryDatabase) ProtectedDescriptorPage(ctx context.Context, limit int32, cursor string) ([]map[string]any, string, error) {
	return readProtectedShellDescriptorDocuments(func(visit func([]byte) error) (string, error) {
		return p.protectedReader.ReadShellDescriptorPage(ctx, p.writerDB, limit, cursor, descriptors.IncludeAASDescriptorCreatedAt(ctx), descriptors.AASDescriptorCreatedAfter(ctx), visit)
	})
}

// ProtectedDescriptorQuery returns full descriptors from the signed query.
func (p *PostgreSQLAASRegistryDatabase) ProtectedDescriptorQuery(ctx context.Context, limit int32, cursor string, query grammar.Query) ([]map[string]any, string, error) {
	return readProtectedShellDescriptorDocuments(func(visit func([]byte) error) (string, error) {
		return p.protectedReader.ReadShellDescriptorQuery(ctx, p.writerDB, limit, cursor, query, visit)
	})
}

func readProtectedShellDescriptorDocuments(read func(func([]byte) error) (string, error)) ([]map[string]any, string, error) {
	documents := make([]map[string]any, 0)
	next, err := read(func(doc []byte) error {
		descriptor, err := model.DecodeStoredAssetAdministrationShellDescriptor(doc)
		if err != nil {
			return fmt.Errorf("AASREG-LISTDESC-DECODE: %w", err)
		}
		result, err := descriptor.ToJsonable()
		if err != nil {
			return fmt.Errorf("AASREG-LISTDESC-ENCODE: %w", err)
		}
		documents = append(documents, result)
		return nil
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("AASREG-LISTDESC-PROJECTION unsupported descriptor page")
	}
	return documents, next, err
}

func (p *PostgreSQLAASRegistryDatabase) readProtectedEmbeddedDescriptor(ctx context.Context, parentID, childID string) (model.SubmodelDescriptor, error) {
	var result model.SubmodelDescriptor
	document, revision, err := p.protectedReader.ReadEmbeddedDescriptor(ctx, p.writerDB, parentID, childID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return result, common.NewErrNotFound("Submodel Descriptor not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return result, common.NewErrServiceUnavailable("AASREG-EMBEDDEDESC-PROJECTION unsupported embedded descriptor")
	case err != nil:
		return result, fmt.Errorf("AASREG-EMBEDDEDESC-READ: %w", err)
	}
	result, err = model.DecodeStoredSubmodelDescriptor(document)
	if err != nil {
		return result, fmt.Errorf("AASREG-EMBEDDEDESC-DECODE: %w", err)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAASDescriptor, parentID), revision)
	return result, nil
}

func (p *PostgreSQLAASRegistryDatabase) readProtectedEmbeddedDescriptorPage(ctx context.Context, parentID string, limit int32, cursor string) ([]model.SubmodelDescriptor, string, error) {
	if limit <= 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	documents, next, revision, err := p.protectedReader.ReadEmbeddedDescriptorPage(ctx, p.writerDB, parentID, limit, cursor)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, "", common.NewErrNotFound("AAS Descriptor not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return nil, "", common.NewErrServiceUnavailable("AASREG-EMBEDDEDESCPAGE-PROJECTION unsupported embedded descriptor page")
	case err != nil:
		return nil, "", fmt.Errorf("AASREG-EMBEDDEDESCPAGE-READ: %w", err)
	}
	var raw []json.RawMessage
	if err = json.Unmarshal(documents, &raw); err != nil {
		return nil, "", fmt.Errorf("AASREG-EMBEDDEDESCPAGE-ENVELOPE: %w", err)
	}
	result := make([]model.SubmodelDescriptor, 0, len(raw))
	for _, doc := range raw {
		value, err := model.DecodeStoredSubmodelDescriptor(doc)
		if err != nil {
			return nil, "", fmt.Errorf("AASREG-EMBEDDEDESCPAGE-DECODE: %w", err)
		}
		result = append(result, value)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAASDescriptor, parentID), revision)
	return result, next, nil
}
