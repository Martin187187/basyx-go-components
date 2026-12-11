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
	"crypto/rsa"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/aasregistry"
	aasapi "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/api"
	aasdb "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/jws"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	"github.com/eclipse-basyx/basyx-go-components/internal/conceptdescriptionrepository"
	"github.com/eclipse-basyx/basyx-go-components/internal/discoveryservice"
	"github.com/eclipse-basyx/basyx-go-components/internal/smregistry"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	smdb "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	aascontroller "github.com/eclipse-basyx/basyx-go-components/pkg/aasrepositoryapi/go"
	discoverycontroller "github.com/eclipse-basyx/basyx-go-components/pkg/discoveryapi"
	controller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
)

// Service names supply the default policy scope and choose the ordinary router.
const (
	EnvironmentServiceName = "aasenvironmentservice"
	ShellServiceName       = "aasrepositoryservice"
)

// RunProtectedRepository starts the scoped Shell Repository or Environment with its configured payload roles.
func RunProtectedRepository(ctx context.Context, cfg *common.Config, service string) error {
	if service != EnvironmentServiceName && service != ShellServiceName {
		return fmt.Errorf("AASENV-ENFORCEMENT-SERVICE unknown repository service")
	}
	if service == ShellServiceName {
		if err := ValidateStandaloneAASRepositoryRegistrySyncConfig(cfg); err != nil {
			return err
		}
	}
	component, metric := "AASENV", "AASEnvironmentService"
	if service == ShellServiceName {
		component, metric = "AASREPO", "AASRepositoryService"
	}
	var authenticateAsync []func(http.Handler) http.Handler
	if service == EnvironmentServiceName {
		authenticateAsync = append(authenticateAsync, auth.RequireAuthenticationForAsyncRoutes(cfg.Server.ContextPath, asyncUploadPath))
	}
	return protectedservice.Run(ctx, cfg, service, component, metric, func(routes protectedservice.Routes) (func(), error) {
		signing := loadProtectedSigning(ctx, cfg.JWS)
		feedRoots := eventfeed.RetainedCombinedReads
		if service == ShellServiceName {
			feedRoots = eventfeed.RetainedShellReads
		}
		if err := dbpolicy.MountRetainedEventFeed(cfg, routes.Router, routes.Control, routes.Reader, feedRoots); err != nil {
			return nil, err
		}
		reservedConnections := 0
		if service == EnvironmentServiceName {
			reservedConnections = 1
		}
		routes.MountVerification(cfg, reservedConnections)
		if err := mountRepositoryDescription(routes, service); err != nil {
			return nil, err
		}
		return routes.WithWriter(cfg, service, func(writer *dbpolicy.Writer) error {
			if err := validateProtectedRegistrySync(cfg, service, writer != nil); err != nil {
				return err
			}
			if err := mountProtectedShellReads(ctx, cfg, routes, writer, service == EnvironmentServiceName, signing); err != nil {
				return err
			}
			for _, pattern := range auth.LinkedSubmodelReadPatterns() {
				routes.Runtime.SetGuardedAdmission(http.MethodGet, pattern, routes.Reader.LinkedSubmodelAdmission(routes.Control))
			}
			routes.RegisterIdentifierPage("/query/shells")
			routes.Runtime.RegisterIdentifierPage("/shells/$reference")
			routes.Runtime.RegisterIdentifierPage(dbpolicy.ShellCollection)
			if service == ShellServiceName {
				mountStandaloneShellSerialization(routes)
				return nil
			}
			mountProtectedSerialization(routes)
			if err := discoveryservice.MountProtected(cfg, routes, writer); err != nil {
				return err
			}
			if err := aasregistry.MountProtected(cfg, routes, writer); err != nil {
				return err
			}
			if err := smregistry.MountProtectedDescriptor(cfg, routes, writer); err != nil {
				return err
			}
			if err := conceptdescriptionrepository.MountProtected(cfg, routes, writer); err != nil {
				return err
			}
			if err := mountProtectedDescriptorBulk(ctx, cfg, routes, writer); err != nil {
				return err
			}
			if err := mountProtectedEnvironmentSubmodels(ctx, cfg, routes, writer, signing); err != nil {
				return err
			}
			routes.RegisterIdentifierPage("/query/submodels")
			return mountProtectedEnvironmentUpload(ctx, cfg, routes, writer)
		})
	}, authenticateAsync...)
}

func mountProtectedDescriptorBulk(ctx context.Context, cfg *common.Config, routes protectedservice.Routes, writer *dbpolicy.Writer) error {
	if writer == nil {
		return nil
	}
	manager, err := writer.NewDescriptorJobManager(ctx, asyncjob.EnvironmentDescriptorJobs)
	if err != nil {
		return fmt.Errorf("AASENV-ENFORCEMENT-DESCBULK-STORE: %w", err)
	}
	aasregistry.MountProtectedBulkSubmissions(cfg, routes, writer, manager)
	smregistry.MountProtectedBulkWithManager(cfg, routes, writer, manager)
	return nil
}

func mountProtectedEnvironmentSubmodels(ctx context.Context, cfg *common.Config, mounts protectedservice.Routes, writer *dbpolicy.Writer, signing protectedSigning) error {
	backend, err := newProtectedSubmodelReader(mounts.Control, mounts.Reader, cfg.Server.StrictVerification, signing)
	if err != nil {
		return err
	}
	if writer != nil {
		if err = backend.SetProtectedWriter(writer, cfg); err != nil {
			return err
		}
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, "/submodels", backend.CreateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, auth.SubmodelElementFullPagePattern, backend.ElementAppendAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, auth.SubmodelElementItemPattern, backend.ElementAppendAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelResourcePattern, backend.DeleteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelElementItemPattern+"/attachment", backend.FileAttachmentDeleteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelElementItemPattern+"/attachment", backend.FileAttachmentPutAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelElementItemPattern, backend.ElementDeleteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelResourcePattern, backend.PutAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelRootValuePattern, backend.ValueUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern+"/$value", backend.PropertyPointUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern+"/$metadata", backend.ElementMetadataUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelElementItemPattern, backend.NamedElementWriteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern, backend.NamedElementWriteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelMetadataPattern, backend.MetadataUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelResourcePattern, backend.MetadataUpdateAdmission())
	}

	operationJobs, err := smapi.NewProtectedAsyncJobManager(ctx, backend)
	if err != nil {
		return err
	}
	registerScopedOperations(mounts, backend, false, operationJobs != nil)
	service := NewCustomSubmodelRepositoryService(smapi.NewSubmodelRepositoryAPIAPIService(ctx, *backend, operationJobs),
		&Persistence{SubmodelRepository: backend}, RegistrySyncConfig{})
	routes := controller.NewSubmodelRepositoryAPIAPIController(service, "", cfg.Server.StrictVerification).Routes()
	guard := common.NewConditionalGuard(cfg)
	for _, route := range routes {
		if isMountedEnvironmentSubmodel(route.Method, route.Pattern, writer != nil) {
			mounts.Router.Method(route.Method, route.Pattern, guard.Wrap(route.Pattern, backend.ProtectedRoute(route.Method, route.Pattern, route.HandlerFunc)))
		}
	}
	mounts.Runtime.RegisterSubmodelPages()
	return nil
}

func isMountedEnvironmentSubmodel(method, pattern string, hasWriter bool) bool {
	if hasWriter && auth.IsProtectedAsyncOperation(method, pattern, false) {
		return true
	}
	switch method {
	case http.MethodGet:
		return auth.IsProtectedSubmodelRead(pattern) || auth.IsProtectedSubmodelSigned(pattern) ||
			auth.IsProtectedSubmodelPage(pattern) || pattern == auth.SubmodelHistoryPattern || pattern == auth.SubmodelRecentChangesPattern
	case http.MethodPost:
		if pattern == "/query/submodels" || auth.IsProtectedInvoke(pattern, false) {
			return true
		}
	}
	return hasWriter && auth.IsProtectedSubmodelWrite(method, pattern)
}

func mountRepositoryDescription(routes protectedservice.Routes, service string) error {
	if service == EnvironmentServiceName {
		route := discoverycontroller.NewDescriptionAPIAPIController(NewDescriptionService()).Routes()["GetDescription"]
		return routes.MountDescription(route.Method, route.Pattern, route.HandlerFunc)
	}
	route := aascontroller.NewDescriptionAPIAPIController(aascontroller.NewDescriptionAPIAPIService()).Routes()["GetSelfDescription"]
	return routes.MountDescription(route.Method, route.Pattern, route.HandlerFunc)
}

func newProtectedSubmodelReader(control *sql.DB, reader *dbpolicy.Reader, strict string, signing protectedSigning) (*smdb.SubmodelDatabase, error) {
	backend, err := smdb.NewSubmodelDatabaseFromPools(control, control, signing.privateKey, strict)
	if err != nil {
		return nil, err
	}
	backend.SetProtectedReader(reader)
	backend.SetStrictControl(true)
	backend.SetJWSCertificateChain(signing.certificateChain)
	return backend, nil
}

func mountProtectedShellReads(ctx context.Context, cfg *common.Config, mounts protectedservice.Routes, writer *dbpolicy.Writer, hierarchy bool, signing protectedSigning) error {
	shell, err := aasdb.NewAssetAdministrationShellDatabaseFromDB(mounts.Control, cfg.Server.StrictVerification)
	if err != nil {
		return err
	}
	shell.SetProtectedReader(mounts.Reader)
	shell.SetProtectedWriter(writer)
	shell.SetJWSPrivateKey(signing.privateKey)
	shell.SetJWSCertificateChain(signing.certificateChain)
	if writer != nil {
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, dbpolicy.ShellCollection, writer.HasRepositoryCreateGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, auth.ShellReferencePagePattern, writer.HasShellReferenceAppendGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.ShellResourcePattern, writer.HasResourceMutationGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.ShellSubmodelReferencePattern, writer.HasShellReferenceDeleteGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.ShellThumbnailPattern, writer.HasShellThumbnailDeleteGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.ShellResourcePattern, writer.HasResourceMutationGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.ShellAssetInformationPattern, writer.HasShellAssetInformationUpdateGrant)
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.ShellThumbnailPattern, writer.HasShellThumbnailPutGrant)
	}
	submodels, err := newProtectedSubmodelReader(mounts.Control, mounts.Reader, cfg.Server.StrictVerification, protectedSigning{})
	if err != nil {
		return err
	}
	linkedWrite := writer != nil && !smdb.ProtectedWriterNeedsRecorder(cfg)
	if linkedWrite {
		if err = submodels.SetProtectedWriter(writer, cfg); err != nil {
			return err
		}
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, auth.LinkedElementFullPattern, submodels.ElementAppendAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, auth.LinkedElementReadPattern, submodels.ElementAppendAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedSubmodelValuePattern, submodels.ValueUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedElementReadPattern+"/$value", submodels.PropertyPointUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedElementReadPattern+"/$metadata", submodels.ElementMetadataUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.LinkedElementReadPattern, submodels.NamedElementWriteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedElementReadPattern, submodels.NamedElementWriteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedSubmodelMetadataPattern, submodels.MetadataUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPatch, auth.LinkedSubmodelPattern, submodels.MetadataUpdateAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.LinkedElementAttachmentReadPattern, submodels.FileAttachmentDeleteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.LinkedElementAttachmentReadPattern, submodels.FileAttachmentPutAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.LinkedSubmodelPattern, submodels.LinkedSubmodelDeleteAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodPut, auth.LinkedSubmodelPattern, submodels.LinkedPutAdmission())
		mounts.Runtime.SetGuardedAdmission(http.MethodDelete, auth.LinkedElementReadPattern, submodels.ElementDeleteAdmission())
	}
	operationJobs, err := smapi.NewProtectedAsyncJobManager(ctx, submodels)
	if err != nil {
		return err
	}
	registerScopedOperations(mounts, submodels, true, operationJobs != nil)
	service := NewCustomAASRepositoryService(aasapi.NewAssetAdministrationShellRepositoryAPIAPIService(ctx, shell, submodels, hierarchy, operationJobs), &Persistence{AASRepository: shell}, RegistrySyncConfig{})
	routes := aascontroller.NewAssetAdministrationShellRepositoryAPIAPIController(service, "", cfg.Server.StrictVerification).Routes()
	guard := common.NewConditionalGuard(cfg)
	mounted := 0
	for _, r := range routes {
		if isMountedProtectedShell(r.Method, r.Pattern, writer != nil, linkedWrite) {
			mounts.Router.Method(r.Method, r.Pattern, guard.Wrap(r.Pattern, r.HandlerFunc))
			mounted++
		}
	}
	expected := 11 + len(auth.LinkedSubmodelReadPatterns()) + len(auth.ProtectedInvokePatterns(true))
	if writer != nil {
		expected += 8
	}
	if linkedWrite {
		expected += 14
		submit, poll := auth.ProtectedAsyncOperationPatterns(true)
		expected += len(submit) + len(poll)
	}
	if mounted != expected {
		return fmt.Errorf("AASREPO-ENFORCEMENT-ROUTE missing protected Shell representation")
	}
	return nil
}

func isMountedProtectedShell(method, pattern string, hasWriter, linkedWrite bool) bool {
	if linkedWrite && auth.IsProtectedAsyncOperation(method, pattern, true) {
		return true
	}
	switch method {
	case http.MethodGet:
		return isMountedShellGet(pattern)
	case http.MethodPost:
		if pattern == "/query/shells" || auth.IsProtectedInvoke(pattern, true) {
			return true
		}
	}
	return hasWriter && isProtectedShellMutation(method, pattern) || linkedWrite && auth.IsProtectedLinkedSubmodelWrite(method, pattern)
}

func registerScopedOperations(mounts protectedservice.Routes, backend *smdb.SubmodelDatabase, linked, hasQueue bool) {
	for _, pattern := range auth.ProtectedInvokePatterns(linked) {
		mounts.Runtime.SetGuardedAdmission(http.MethodPost, pattern, backend.OperationDispatchAdmission())
	}
	if hasQueue {
		submit, poll := auth.ProtectedAsyncOperationPatterns(linked)
		for _, pattern := range submit {
			mounts.Runtime.SetGuardedAdmission(http.MethodPost, pattern, backend.OperationDispatchAdmission())
		}
		for _, pattern := range poll {
			mounts.Runtime.SetGuardedAdmission(http.MethodGet, pattern, backend.OperationDispatchAdmission())
		}
	}
}

func isMountedShellGet(path string) bool {
	switch path {
	case auth.ShellResourcePattern + "/$signed", auth.ShellResourcePattern + "/$history", "/shells/$reference", dbpolicy.ShellCollection, auth.ShellRecentChangesPattern:
		return true
	default:
		return auth.IsProtectedShellRead(path) || auth.IsLinkedSubmodelRead(path)
	}
}

type protectedSigning struct {
	privateKey       *rsa.PrivateKey
	certificateChain []string
}

func loadProtectedSigning(ctx context.Context, config common.JWSConfig) protectedSigning {
	if config.PrivateKeyPath == "" {
		return protectedSigning{}
	}
	key, err := jws.LoadPrivateKey(config.PrivateKeyPath)
	if err != nil {
		slog.WarnContext(ctx, "JWS private key unavailable for signed responses", "error.code", "AASREPO-ENFORCEMENT-JWS-LOADKEY", "error", err)
		return protectedSigning{}
	}
	signing, err := jws.LoadSigningOptions(config.CertificateChainPath)
	if err != nil {
		slog.WarnContext(ctx, "JWS certificate chain unavailable for signed responses", "error.code", "AASREPO-ENFORCEMENT-JWS-LOADCHAIN", "error", err)
	}
	return protectedSigning{privateKey: key, certificateChain: signing.CertificateChain}
}

func isProtectedShellMutation(method, path string) bool {
	switch method {
	case http.MethodPost:
		return path == dbpolicy.ShellCollection || path == auth.ShellReferencePagePattern
	case http.MethodPut:
		return path == auth.ShellResourcePattern || path == auth.ShellAssetInformationPattern || path == auth.ShellThumbnailPattern
	case http.MethodDelete:
		return path == auth.ShellResourcePattern || path == auth.ShellSubmodelReferencePattern || path == auth.ShellThumbnailPattern
	default:
		return false
	}
}

func validateProtectedRegistrySync(cfg *common.Config, service string, hasWriter bool) error {
	if !hasWriter {
		return nil
	}
	if cfg.General.AASRegistryIntegration {
		return fmt.Errorf("AASREPO-ENFORCEMENT-CREATESYNC atomic registry synchronization requires a qualified writer")
	}
	if service == EnvironmentServiceName && cfg.General.SubmodelRegistryIntegration {
		return fmt.Errorf("AASENV-ENFORCEMENT-SUBMODELSYNC atomic Submodel Registry synchronization requires a qualified writer")
	}
	return nil
}
