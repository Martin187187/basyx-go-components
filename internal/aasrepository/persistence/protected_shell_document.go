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

// Package persistence contains the implementation of the AssetAdministrationShellRepositoryDatabase interface using PostgreSQL as the underlying database.
package persistence

import (
	"context"
	"database/sql"
	"errors"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

// ProjectShellDocument handles only the signed ordinary Shell GET.
func (s *AssetAdministrationShellDatabase) ProjectShellDocument(ctx context.Context, identifier string) (map[string]any, bool, error) {
	if s.protectedReader == nil {
		return nil, false, nil
	}
	doc, err := s.protectedReader.ReadShellDocument(ctx, s.db, identifier)
	return doc, true, shellDocumentReadError(identifier, err)
}

func shellDocumentReadError(identifier string, err error) error {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return shellNotFound(identifier)
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("AASREPO-GETAASBYID-PROJECTION unqualified Shell representation or policy")
	default:
		return err
	}
}

// OpenProtectedThumbnail reads the authorized thumbnail without exposing its storage identity.
func (s *AssetAdministrationShellDatabase) OpenProtectedThumbnail(ctx context.Context, identifier string) (model.StreamDownload, string, error) {
	body, location, err := s.protectedReader.OpenShellThumbnail(ctx, s.db, identifier)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return model.StreamDownload{}, "", shellNotFound(identifier)
	case common.IsPostgresErrorCode(err, "0A000"):
		return model.StreamDownload{}, "", common.NewErrServiceUnavailable("AASREPO-GETTHUMBNAIL-PROFILE unqualified thumbnail or policy")
	default:
		return body, location, err
	}
}

// ProjectShellDocumentPage uses the configured dedicated reader for the signed page.
func (s *AssetAdministrationShellDatabase) ProjectShellDocumentPage(ctx context.Context, limit int32, cursor, name string,
	assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime) ([]map[string]any, string, error) {
	documents, next, err := s.protectedReader.ReadShellDocumentPage(ctx, s.db, limit, cursor, name, assets, created, updated)
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("AASREPO-SHELLPAGE-PROFILE protected Shell page requires a qualified policy or stored shape")
	}
	return documents, next, err
}

// ProjectShellFullQuery returns scoped Shell documents for the signed semantic POST read.
func (s *AssetAdministrationShellDatabase) ProjectShellFullQuery(ctx context.Context, limit int32, cursor string,
	query grammar.Query) ([]map[string]any, string, error) {
	documents, next, err := s.protectedReader.ReadShellFullQuery(ctx, s.db, limit, cursor, query)
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("AASREPO-SHELLQUERY-PROFILE protected Shell query requires a qualified expression, policy or stored shape")
	}
	return documents, next, err
}

// ProjectShellRecentChanges returns the authorized dated metadata without loading Shell payloads.
func (s *AssetAdministrationShellDatabase) ProjectShellRecentChanges(ctx context.Context, limit int32, cursor, name string,
	assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime,
) ([]model.AssetAdministrationShellRecentChange, string, error) {
	return s.protectedReader.ReadShellRecentChanges(ctx, s.db, limit, cursor, name, assets, created, updated)
}
