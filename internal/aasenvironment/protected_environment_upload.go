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

package aasenvironment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	aastypes "github.com/FriedJannik/aas-go-sdk/types"
	aasdb "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	commonmodel "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	cddb "github.com/eclipse-basyx/basyx-go-components/internal/conceptdescriptionrepository/persistence"
	smdb "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
)

type protectedEnvironmentUpload struct {
	writer *dbpolicy.Writer
	mode   commonmodel.VerificationMode
}

func mountProtectedEnvironmentUpload(ctx context.Context, cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	if writer == nil {
		return nil
	}
	mode, err := commonmodel.ParseVerificationMode(cfg.Server.StrictVerification)
	if err != nil {
		return fmt.Errorf("AASENV-ENVUPLOAD-VERIFICATION: %w", err)
	}
	service := &UploadAPIService{protected: &protectedEnvironmentUpload{writer: writer, mode: mode}}
	routes.Runtime.SetGuardedAdmission(http.MethodPost, dbpolicy.EnvironmentUploadPath, writer.HasEnvironmentUploadGrant)
	RegisterUploadAPI(routes.Router, service, cfg.General.UploadMaxSizeBytes, writer.StageEnvironmentUpload)
	return mountProtectedEnvironmentAsync(ctx, cfg, routes, writer, service)
}

func mountProtectedEnvironmentAsync(ctx context.Context, cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer, service *UploadAPIService) error {
	maximum := routes.Control.Stats().MaxOpenConnections
	if maximum == 1 {
		return nil
	}
	capacity := 64
	if maximum > 1 {
		capacity = max(1, maximum/asyncUploadPoolShare)
	}
	jobs, err := writer.NewEnvironmentAsyncJobs(ctx, capacity)
	if err != nil {
		return fmt.Errorf("AASENV-ENVUPLOAD-ASYNC: %w", err)
	}
	service.asyncJobs = jobs.Manager
	service.scopedAsyncUploads = jobs
	routes.Runtime.SetGuardedAdmission(http.MethodPost, asyncUploadPath, writer.HasEnvironmentUploadGrant)
	routes.Runtime.SetGuardedAdmission(http.MethodGet, asyncUploadPath+"/status/{handleId}", writer.HasEnvironmentAsyncReadGrant)
	routes.Runtime.SetGuardedAdmission(http.MethodGet, asyncUploadPath+"/result/{handleId}", writer.HasEnvironmentAsyncReadGrant)
	RegisterAsyncUploadAPI(routes.Router, service, cfg.General.UploadMaxSizeBytes, writer.StageEnvironmentUpload, jobs.Manager.TryAcquireExecutionSlotLease)
	return nil
}

func (s *protectedEnvironmentUpload) importDocument(ctx context.Context, file io.ReadSeeker, upload environmentImport) error {
	if len(upload.binaryContent) != 0 {
		return common.NewErrServiceUnavailable("AASENV-ENVUPLOAD-BINARY package attachments or thumbnails require a qualified upload writer")
	}
	raw, err := s.canonicalDocument(upload.environment)
	if err != nil {
		return err
	}
	return s.writer.ImportEnvironment(ctx, file, raw)
}

func (s *protectedEnvironmentUpload) canonicalDocument(environment aastypes.IEnvironment) ([]byte, error) {
	if err := s.validateDocument(environment); err != nil {
		return nil, err
	}
	document, err := jsonization.ToJsonable(environment)
	if err != nil {
		return nil, common.NewErrBadRequest("AASENV-ENVUPLOAD-JSON " + err.Error())
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, common.NewErrBadRequest("AASENV-ENVUPLOAD-MARSHAL " + err.Error())
	}
	return raw, nil
}

func (s *protectedEnvironmentUpload) validateDocument(environment aastypes.IEnvironment) error {
	for _, description := range environment.ConceptDescriptions() {
		if err := cddb.ValidateConceptDescriptionForWrite(description, s.mode, "CDREPO-PUTCD"); err != nil {
			return err
		}
	}
	for _, submodel := range environment.Submodels() {
		if err := smdb.ValidateSubmodelForWrite(submodel, s.mode, "SMREPO-PUTSM"); err != nil {
			return err
		}
	}
	for _, shell := range environment.AssetAdministrationShells() {
		if err := aasdb.ValidateShellForWrite(shell, s.mode, "AASREPO-PUTAAS"); err != nil {
			return err
		}
	}
	return nil
}
