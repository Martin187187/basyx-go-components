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

// Package aasregistry starts the protected AAS Registry operations.
package aasregistry

import (
	"context"
	"fmt"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/aasregistry/api"
	registrydb "github.com/eclipse-basyx/basyx-go-components/internal/aasregistry/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	controller "github.com/eclipse-basyx/basyx-go-components/pkg/aasregistryapi"
)

// MountProtected installs the ordinary guarded Shell Descriptor operations.
func MountProtected(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	return mountProtected(cfg, routes, writer, false, nil, nil)
}

// MountProtectedBulk shares the scoped descriptor worker and protects job lookups independently.
func MountProtectedBulk(ctx context.Context, cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, dtr bool) error {
	if writer == nil {
		return nil
	}
	prefix := asyncjob.RegistryDescriptorJobs
	if dtr {
		prefix = asyncjob.DTRDescriptorJobs
	}
	manager, err := writer.NewDescriptorJobManager(ctx, prefix)
	if err != nil {
		return fmt.Errorf("ENFORCEMENT-DESCBULK-STORE: %w", err)
	}
	registerProtectedBulk(cfg, routes, writer, manager, dtr, true)
	return nil
}

// MountProtectedBulkSubmissions adds Shell Descriptor writes to the Environment's shared job manager.
func MountProtectedBulkSubmissions(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, manager *asyncjob.Manager) {
	registerProtectedBulk(cfg, routes, writer, manager, false, false)
}

func registerProtectedBulk(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, manager *asyncjob.Manager, dtr, lookups bool) {
	bulk := aasregistryapi.NewBulkHTTPHandler(aasregistryapi.NewGuardedBulkService(manager,
		func(request context.Context, method string, docs []model.AssetAdministrationShellDescriptor, ids []string, failure asyncjob.ItemFailure) (func(context.Context) asyncjob.BulkResult, error) {
			return writer.PrepareShellDescriptorBulk(request, method, docs, ids, failure, dtr)
		}))
	if !cfg.ReBAC.Enabled {
		bulk.RegisterRoutes(routes.Router, lookups)
	} else if lookups {
		bulk.RegisterLookupRoutes(routes.Router)
	}
}

type registryAdapter func(*aasregistryapi.AssetAdministrationShellRegistryAPIAPIService) controller.AssetAdministrationShellRegistryAPIAPIServicer

// MountProtectedDTR installs the guarded operations with DTR request and response handling.
func MountProtectedDTR(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, adapt registryAdapter, listMiddleware ...func(http.Handler) http.Handler) error {
	return mountProtected(cfg, routes, writer, true, adapt, listMiddleware)
}

func mountProtected(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, includeCreatedAt bool, adapt registryAdapter, listMiddleware []func(http.Handler) http.Handler) error {
	backend, err := registrydb.NewPostgreSQLAASRegistryDatabaseFromDB(routes.Control, false)
	if err != nil {
		return err
	}
	backend.SetProtectedReader(routes.Reader)
	backend.SetProtectedWriter(writer)
	service := aasregistryapi.NewAssetAdministrationShellRegistryAPIAPIService(*backend)
	var registryService controller.AssetAdministrationShellRegistryAPIAPIServicer = service
	if adapt != nil {
		registryService = adapt(service)
	}
	handlers := controller.NewAssetAdministrationShellRegistryAPIAPIController(registryService, cfg.Server.ContextPath).Routes()
	if err := routes.MountIdentifierPage(auth.ShellDescriptorQueryPattern, model.Route(handlers["QueryAssetAdministrationShellDescriptors"])); err != nil {
		return err
	}
	routes.Runtime.RegisterIdentifierPage(auth.ShellDescriptorCollection)
	list := model.Route(handlers["GetAllAssetAdministrationShellDescriptors"])
	listRoutes := routes
	if len(listMiddleware) > 0 {
		listRoutes.Router = routes.Router.With(listMiddleware...)
	}
	if err := listRoutes.MountConditional(cfg, http.MethodGet, auth.ShellDescriptorCollection, descriptorRoute(list, includeCreatedAt)); err != nil {
		return err
	}
	point := model.Route(handlers["GetAssetAdministrationShellDescriptorById"])
	if err := routes.MountConditional(cfg, http.MethodGet, auth.ShellDescriptorPattern, descriptorRoute(point, includeCreatedAt)); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodGet, auth.EmbeddedSubmodelDescriptorCollection, routes.Reader.EmbeddedDescriptorPageAdmission(routes.Control))
	childList := model.Route(handlers["GetAllSubmodelDescriptorsThroughSuperpath"])
	if err := routes.MountConditional(cfg, http.MethodGet, auth.EmbeddedSubmodelDescriptorCollection, childList); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodGet, auth.EmbeddedSubmodelDescriptorPattern, routes.Reader.EmbeddedDescriptorAdmission(routes.Control))
	child := model.Route(handlers["GetSubmodelDescriptorByIdThroughSuperpath"])
	if err := routes.MountConditional(cfg, http.MethodGet, auth.EmbeddedSubmodelDescriptorPattern, child); err != nil {
		return err
	}
	if writer == nil {
		return nil
	}
	return mountProtectedDescriptorWrites(cfg, routes, writer, handlers)
}

func mountProtectedDescriptorWrites(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, handlers map[string]controller.Route) error {
	routes.Runtime.SetGuardedAdmission(http.MethodPost, auth.ShellDescriptorCollection, writer.HasRepositoryCreateGrant)
	createRoot := model.Route(handlers["PostAssetAdministrationShellDescriptor"])
	if err := routes.MountConditional(cfg, http.MethodPost, auth.ShellDescriptorCollection, createRoot); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodPut, auth.ShellDescriptorPattern, writer.HasShellDescriptorPutGrant)
	putRoot := model.Route(handlers["PutAssetAdministrationShellDescriptorById"])
	if err := routes.MountConditional(cfg, http.MethodPut, auth.ShellDescriptorPattern, putRoot); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodDelete, auth.ShellDescriptorPattern, writer.HasShellDescriptorDeleteGrant)
	deleteRoot := model.Route(handlers["DeleteAssetAdministrationShellDescriptorById"])
	if err := routes.MountConditional(cfg, http.MethodDelete, auth.ShellDescriptorPattern, deleteRoot); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodPost, auth.EmbeddedSubmodelDescriptorCollection, writer.HasEmbeddedDescriptorCreateGrant)
	createChild := model.Route(handlers["PostSubmodelDescriptorThroughSuperpath"])
	if err := routes.MountConditional(cfg, http.MethodPost, auth.EmbeddedSubmodelDescriptorCollection, createChild); err != nil {
		return err
	}
	putChild := model.Route(handlers["PutSubmodelDescriptorByIdThroughSuperpath"])
	routes.Runtime.SetGuardedAdmission(http.MethodPut, auth.EmbeddedSubmodelDescriptorPattern, writer.HasEmbeddedDescriptorPutGrant)
	if err := routes.MountConditional(cfg, http.MethodPut, auth.EmbeddedSubmodelDescriptorPattern, putChild); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodDelete, auth.EmbeddedSubmodelDescriptorPattern, writer.HasEmbeddedDescriptorDeleteGrant)
	deleteChild := model.Route(handlers["DeleteSubmodelDescriptorByIdThroughSuperpath"])
	return routes.MountConditional(cfg, http.MethodDelete, auth.EmbeddedSubmodelDescriptorPattern, deleteChild)
}

func descriptorRoute(route model.Route, includeCreatedAt bool) model.Route {
	if includeCreatedAt {
		handle := route.HandlerFunc
		route.HandlerFunc = func(w http.ResponseWriter, req *http.Request) {
			handle(w, req.WithContext(descriptors.WithIncludeAASDescriptorCreatedAt(req.Context())))
		}
	}
	return route
}
