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

// Package discoveryservice mounts the guarded Basic Discovery search.
package discoveryservice

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	discoveryapiinternal "github.com/eclipse-basyx/basyx-go-components/internal/discoveryservice/api"
	discoverydb "github.com/eclipse-basyx/basyx-go-components/internal/discoveryservice/persistence"
	"github.com/eclipse-basyx/basyx-go-components/pkg/discoveryapi"
)

type lookupService struct {
	*discoveryapiinternal.AssetAdministrationShellBasicDiscoveryAPIAPIService
	reader       *dbpolicy.Reader
	control      *sql.DB
	createdAfter func(context.Context) (*time.Time, error)
}

// MountProtected mounts the ordinary Basic Discovery identifier search.
func MountProtected(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	return mountLookup(cfg, routes, writer, nil, nil)
}

// MountProtectedDTR preserves the DTR cursor and empty-result representation and its public date parser.
func MountProtectedDTR(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, createdAfter func(context.Context) (*time.Time, error), parse func(http.Handler) http.Handler) error {
	return mountLookup(cfg, routes, writer, createdAfter, parse)
}

func mountLookup(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, createdAfter func(context.Context) (*time.Time, error), parse func(http.Handler) http.Handler) error {
	backend, err := discoverydb.NewPostgreSQLDiscoveryBackendFromPools(routes.Control, routes.Control)
	if err != nil {
		return err
	}
	backend.SetProtectedReader(routes.Reader)
	backend.SetProtectedWriter(writer)
	service := &lookupService{AssetAdministrationShellBasicDiscoveryAPIAPIService: discoveryapiinternal.NewAssetAdministrationShellBasicDiscoveryAPIAPIService(*backend), reader: routes.Reader, control: routes.Control, createdAfter: createdAfter}
	handlers := openapi.NewAssetAdministrationShellBasicDiscoveryAPIAPIController(service).Routes()
	point := handlers["GetAllAssetLinksById"]
	if err := routes.MountConditional(cfg, http.MethodGet, auth.AssetLinkEntryPattern, model.Route{Method: point.Method, Pattern: point.Pattern, HandlerFunc: point.HandlerFunc}); err != nil {
		return err
	}
	if writer != nil {
		routes.Runtime.SetGuardedAdmission(http.MethodDelete, auth.AssetLinkEntryPattern, writer.HasResourceMutationGrant)
		deletion := handlers["DeleteAllAssetLinksById"]
		if err := routes.MountConditional(cfg, http.MethodDelete, auth.AssetLinkEntryPattern, model.Route{
			Method: deletion.Method, Pattern: deletion.Pattern, HandlerFunc: deletion.HandlerFunc,
		}); err != nil {
			return err
		}
		routes.Runtime.SetGuardedAdmission(http.MethodPost, auth.AssetLinkEntryPattern, writer.HasResourceMutationGrant)
		write := handlers["PostAllAssetLinksById"]
		if err := routes.MountConditional(cfg, http.MethodPost, auth.AssetLinkEntryPattern, model.Route{
			Method: write.Method, Pattern: write.Pattern, HandlerFunc: write.HandlerFunc,
		}); err != nil {
			return err
		}
	}
	if parse != nil {
		routes.Router = routes.Router.With(parse)
	}
	for _, op := range []struct{ name, method, pattern string }{
		{"SearchAllAssetAdministrationShellIdsByAssetLink", http.MethodPost, auth.AssetLinkLookupPattern},
		{"GetAllAssetAdministrationShellIdsByAssetLink", http.MethodGet, auth.AssetIDLookupPattern},
	} {
		handler := handlers[op.name]
		routes.Runtime.RegisterIdentifierPage(op.pattern)
		if err := routes.MountConditional(cfg, op.method, op.pattern, model.Route{Method: handler.Method, Pattern: handler.Pattern, HandlerFunc: handler.HandlerFunc}); err != nil {
			return err
		}
	}
	return nil
}

func (s *lookupService) PostAllAssetLinksByID(ctx context.Context, id string, assets []types.ISpecificAssetID) (model.ImplResponse, error) {
	if s.createdAfter == nil {
		return s.AssetAdministrationShellBasicDiscoveryAPIAPIService.PostAllAssetLinksByID(ctx, id, assets)
	}
	if _, err := common.DecodeAPIIdentifier(id); err != nil {
		return common.NewErrorResponse(err, http.StatusBadRequest, "DTRDISC", "PostAllAssetLinksById", "BadRequest-Decode"), nil
	}
	return s.AddAllAssetLinksByID(ctx, id, assets)
}

type assetPageReader func(context.Context, *sql.DB, int32, string, dbpolicy.AssetLookupSelection) ([]string, string, error)

func (s *lookupService) GetAllAssetAdministrationShellIdsByAssetLink(ctx context.Context, encoded []string, limit int32, cursor string) (model.ImplResponse, error) {
	const operation = "GetAllAssetAdministrationShellIdsByAssetLink"
	component, badID := "DISC", "assetIds"
	if s.createdAfter != nil {
		component, badID = "DTRDISC", "BadRequest-DecodeAssetIds"
	}
	anchor, detail, err := common.DecodeAPIPagination(limit, cursor)
	if err != nil {
		if s.createdAfter != nil {
			component = "DIGITALTWINREGISTRY"
		}
		return common.NewErrorResponse(err, http.StatusBadRequest, component, operation, detail), nil
	}
	assets, err := common.DecodeAPISpecificAssetIDs(encoded)
	if err != nil {
		return common.NewErrorResponse(err, http.StatusBadRequest, component, operation, badID), nil
	}
	links := make([]model.AssetLink, len(assets))
	for i, asset := range assets {
		links[i] = model.AssetLink{Name: asset.Name(), Value: asset.Value()}
	}
	return s.searchLinks(ctx, limit, anchor, dbpolicy.AssetLookupSelection{EncodedIDs: encoded, Links: links}, operation, s.reader.ReadEncodedAssetLinkPage)
}

func (s *lookupService) SearchAllAssetAdministrationShellIdsByAssetLink(ctx context.Context, limit int32, cursor string, links []model.AssetLink) (model.ImplResponse, error) {
	const operation = "SearchAllAssetAdministrationShellIdsByAssetLink"
	anchor, detail, err := common.DecodeAPIPagination(limit, cursor)
	if err != nil {
		return common.NewErrorResponse(err, http.StatusBadRequest, "DISC", operation, detail), nil
	}
	return s.searchLinks(ctx, limit, anchor, dbpolicy.AssetLookupSelection{Links: links}, operation, s.reader.ReadAssetLinkPage)
}

func (s *lookupService) searchLinks(ctx context.Context, limit int32, anchor string, selection dbpolicy.AssetLookupSelection, operation string, read assetPageReader) (model.ImplResponse, error) {
	selection.Profile = "discovery"
	if s.createdAfter != nil {
		selection.Profile = "dtr"
		var err error
		selection.CreatedAfter, err = s.createdAfter(ctx)
		if err != nil {
			return common.NewErrorResponse(err, http.StatusBadRequest, "DTR", operation, "createdAfter"), nil
		}
	}
	ids, next, err := read(ctx, s.control, limit, anchor, selection)
	if common.IsErrServiceUnavailable(err) {
		return common.NewErrorResponse(err, http.StatusServiceUnavailable, "DISC", operation, "ProtectedProjection"), nil
	}
	if err != nil {
		return common.NewErrorResponse(err, http.StatusInternalServerError, "DISC", operation, "ProtectedSearch"), err
	}
	metadata := common.APIPagingMetadata(next)
	if selection.Profile == "dtr" && len(ids) == 0 {
		return model.Response(http.StatusOK, map[string]any{"paging_metadata": metadata}), nil
	}
	if ids == nil {
		ids = []string{}
	}
	return model.Response(http.StatusOK, model.GetAllAssetAdministrationShellIdsByAssetLink200Response{PagingMetadata: metadata, Result: ids}), nil
}
