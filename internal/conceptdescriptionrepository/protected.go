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

// Package conceptdescriptionrepository starts the guarded Concept Description Repository operations.
package conceptdescriptionrepository

import (
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	"github.com/eclipse-basyx/basyx-go-components/internal/conceptdescriptionrepository/api"
	"github.com/eclipse-basyx/basyx-go-components/internal/conceptdescriptionrepository/persistence"
	controller "github.com/eclipse-basyx/basyx-go-components/pkg/conceptdescriptionrepositoryapi/go"
)

// MountProtected registers the ordinary read and mutation controllers with their scoped operations.
func MountProtected(cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	backend, err := persistence.NewConceptDescriptionBackendFromPools(routes.Control, routes.Control, cfg.Server.StrictVerification)
	if err != nil {
		return err
	}
	backend.SetProtectedReader(routes.Reader)
	backend.SetProtectedWriter(writer)
	service := api.NewConceptDescriptionRepositoryAPIAPIService(backend)
	handlers := controller.NewConceptDescriptionRepositoryAPIAPIController(service, "", cfg.Server.StrictVerification).Routes()
	if err := routes.MountIdentifierPage(auth.ConceptDescriptionQueryPattern, handlers["QueryConceptDescriptions"]); err != nil {
		return err
	}
	routes.Runtime.RegisterIdentifierPage(dbpolicy.ConceptCollection)
	if err := routes.MountConditional(cfg, http.MethodGet, dbpolicy.ConceptCollection, handlers["GetAllConceptDescriptions"]); err != nil {
		return err
	}
	if err := routes.MountConditional(cfg, http.MethodGet, auth.ConceptDescriptionRecentChangesPattern, handlers["GetAllConceptDescriptionsRecentChanges"]); err != nil {
		return err
	}
	if err := routes.MountConditional(cfg, http.MethodGet, auth.ConceptDescriptionPattern, handlers["GetConceptDescriptionById"]); err != nil {
		return err
	}
	if writer != nil {
		routes.Runtime.SetGuardedAdmission(http.MethodPut, auth.ConceptDescriptionPattern, writer.HasResourceMutationGrant)
		if err := routes.MountConditional(cfg, http.MethodPut, auth.ConceptDescriptionPattern, handlers["PutConceptDescriptionById"]); err != nil {
			return err
		}
		routes.Runtime.SetGuardedAdmission(http.MethodDelete, auth.ConceptDescriptionPattern, writer.HasResourceMutationGrant)
		if err := routes.MountConditional(cfg, http.MethodDelete, auth.ConceptDescriptionPattern, handlers["DeleteConceptDescriptionById"]); err != nil {
			return err
		}
		routes.Runtime.SetGuardedAdmission(http.MethodPost, dbpolicy.ConceptCollection, writer.HasRepositoryCreateGrant)
		return routes.MountConditional(cfg, http.MethodPost, dbpolicy.ConceptCollection, handlers["PostConceptDescription"])
	}
	return nil
}
