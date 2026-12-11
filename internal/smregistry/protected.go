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

// Package smregistry starts the standalone and composed Submodel Registry protected operations.
package smregistry

import (
	"context"
	"fmt"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	registry "github.com/eclipse-basyx/basyx-go-components/internal/smregistry/api"
	"github.com/eclipse-basyx/basyx-go-components/internal/smregistry/persistence"
	controller "github.com/eclipse-basyx/basyx-go-components/pkg/smregistry"
)

// MountProtectedDescriptor registers the guarded global descriptor operations.
func MountProtectedDescriptor(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	backend, err := smregistrypostgresql.NewPostgreSQLSMBackendFromDB(routes.Control)
	if err != nil {
		return err
	}
	backend.SetProtectedReader(routes.Reader)
	backend.SetProtectedWriter(writer)
	service := registry.NewSubmodelRegistryAPIAPIService(*backend)
	handlers := controller.NewSubmodelRegistryAPIAPIController(service, cfg.Server.ContextPath).Routes()
	if err := routes.MountConditional(cfg, http.MethodGet, dbpolicy.SubmodelDescriptorCollection, model.Route(handlers["GetAllSubmodelDescriptors"])); err != nil {
		return err
	}
	routes.Runtime.RegisterIdentifierPage(dbpolicy.SubmodelDescriptorCollection)
	if err := routes.MountIdentifierPage(auth.SubmodelDescriptorQueryPattern, model.Route(handlers["QuerySubmodelDescriptors"])); err != nil {
		return err
	}
	if err := routes.MountConditional(cfg, http.MethodGet, auth.SubmodelDescriptorPattern, model.Route(handlers["GetSubmodelDescriptorById"])); err != nil {
		return err
	}
	if writer == nil {
		return nil
	}
	routes.Runtime.SetGuardedAdmission(http.MethodPost, dbpolicy.SubmodelDescriptorCollection, writer.HasRepositoryCreateGrant)
	if err := routes.MountConditional(cfg, http.MethodPost, dbpolicy.SubmodelDescriptorCollection, model.Route(handlers["PostSubmodelDescriptor"])); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelDescriptorPattern, writer.HasResourceMutationGrant)
	if err := routes.MountConditional(cfg, http.MethodPut, auth.SubmodelDescriptorPattern, model.Route(handlers["PutSubmodelDescriptorById"])); err != nil {
		return err
	}
	routes.Runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelDescriptorPattern, writer.HasResourceMutationGrant)
	return routes.MountConditional(cfg, http.MethodDelete, auth.SubmodelDescriptorPattern, model.Route(handlers["DeleteSubmodelDescriptorById"]))
}

// MountProtectedBulk mounts the standalone Submodel Registry job manager.
func MountProtectedBulk(ctx context.Context, cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	if writer == nil {
		return nil
	}
	manager, err := writer.NewDescriptorJobManager(ctx, asyncjob.SubmodelDescriptorJobs)
	if err != nil {
		return fmt.Errorf("SMREG-ENFORCEMENT-DESCBULK-STORE: %w", err)
	}
	MountProtectedBulkWithManager(cfg, routes, writer, manager)
	return nil
}

// MountProtectedBulkWithManager shares the bulk result and status endpoints with the Environment.
func MountProtectedBulkWithManager(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, manager *asyncjob.Manager) {
	bulk := registry.NewBulkHTTPHandler(registry.NewGuardedBulkService(manager, writer.PrepareSubmodelDescriptorBulk))
	if !cfg.ReBAC.Enabled {
		bulk.RegisterRoutes(routes.Router, true)
		return
	}
	bulk.RegisterLookupRoutes(routes.Router)
}
