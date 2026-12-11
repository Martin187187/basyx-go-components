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

// Package main implements the Submodel Repository Service server.
package main

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"embed"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/eclipse-basyx/basyx-go-components/internal/aasenvironment"
	aasregistrydb "github.com/eclipse-basyx/basyx-go-components/internal/aasregistry/persistence"
	aasrepositorydb "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeedsetup"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/jws"
	commonmodel "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/telemetry"
	smregistrydb "github.com/eclipse-basyx/basyx-go-components/internal/smregistry/persistence"
	"github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	persistencepostgresql "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	openapi "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
)

//go:embed openapi.yaml
var openapiSpec embed.FS

func runServer(ctx context.Context, configPath string) error {
	// Load configuration
	cfg, err := common.LoadConfig(configPath)
	if err != nil {
		return err
	}
	if _, err = common.ConfigureLogging(cfg, "submodelrepositoryservice", configPath, os.Stderr); err != nil {
		return err
	}
	poolCtx, err := repositoryPoolContext(ctx, cfg)
	if err != nil {
		return err
	}
	telemetryRuntime, err := telemetry.Configure(ctx, "submodelrepositoryservice")
	if err != nil {
		return err
	}
	defer telemetryRuntime.Shutdown(ctx)

	if err := commonmodel.SetVerificationMode(cfg.Server.StrictVerification); err != nil {
		return err
	}
	history.Configure(history.Config{
		Mode:                 cfg.History.Mode,
		RetentionDays:        cfg.History.RetentionDays,
		FullSnapshotInterval: cfg.History.FullSnapshotInterval,
		Immutability:         cfg.History.Immutability,
		AuditIdentityMode:    cfg.History.AuditIdentityMode,
	})
	history.AddServiceProfiles(common.SubmodelRepositoryHistoryServiceProfile)
	if err = history.ConfigureEvidence(ctx, cfg.History.Evidence); err != nil {
		return err
	}

	if err = aasenvironment.ValidateStandaloneSubmodelRepositoryRegistrySyncConfig(cfg); err != nil {
		return err
	}
	registrySyncConfig, err := aasenvironment.NewRegistrySyncConfig(
		cfg.General.AASRegistryIntegration,
		cfg.General.SubmodelRegistryIntegration,
		cfg.General.ExternalURL,
	)
	if err != nil {
		return err
	}

	// Create Chi router
	r := chi.NewRouter()

	// Make configuration available in request contexts.
	r.Use(common.ConfigMiddleware(cfg))

	common.AddCors(r, cfg)
	common.AddHealthEndpoint(r, cfg)

	// Add Swagger UI
	if err := common.AddSwaggerUIFromFS(r, openapiSpec, "openapi.yaml", "Submodel Repository API", "/swagger", "/api-docs/openapi.yaml", cfg); err != nil {
		slog.WarnContext(ctx, "Swagger UI unavailable", "error.code", "SMREPOSITORY-SWAGGER-INIT", "error", err)
	}

	// Instantiate generated services & controllers
	// ==== Submodel Repository Service ====

	privateKey, signingOptions := loadSigningKeys(ctx, cfg)

	pools, err := common.OpenPostgresPoolsWithSchemaValidation(poolCtx, cfg, "submodelrepositoryservice", common.CURRENT_DATABASE_VERSION)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := pools.Close(); closeErr != nil {
			slog.ErrorContext(ctx, "database pool shutdown failed", "error.code", "SMREPOSITORY-DB-CLOSE", "error", closeErr)
		}
	}()
	sharedDB := pools.Writer
	strictControl, asyncJobManager, err := startRepositoryStorage(ctx, cfg, sharedDB)
	if err != nil {
		return err
	}

	smDatabase, err := persistencepostgresql.NewSubmodelDatabaseFromPools(pools.Writer, pools.Reader, privateKey, cfg.Server.StrictVerification)
	if err != nil {
		return err
	}
	smDatabase.SetStrictControl(strictControl)
	closeProtected, asyncJobManager, err := openProtectedRepositoryStorage(poolCtx, cfg, smDatabase, asyncJobManager)
	if err != nil {
		return err
	}
	defer closeProtected()
	smDatabase.SetJWSCertificateChain(signingOptions.CertificateChain)
	smRegistryPersistence, err := smregistrydb.NewPostgreSQLSMBackendFromPools(pools.Writer, pools.Reader)
	if err != nil {
		return err
	}
	aasRepositoryPersistence, err := aasrepositorydb.NewAssetAdministrationShellDatabaseFromPools(pools.Writer, pools.Reader, cfg.Server.StrictVerification)
	if err != nil {
		return err
	}
	aasRegistryPersistence, err := aasregistrydb.NewPostgreSQLAASRegistryDatabaseFromPools(pools.Writer, pools.Reader, cfg.Server.CacheEnabled)

	if err != nil {
		return err
	}

	persistence := &aasenvironment.Persistence{
		DB:                 sharedDB,
		AASRegistry:        aasRegistryPersistence,
		AASRepository:      aasRepositoryPersistence,
		SubmodelRegistry:   smRegistryPersistence,
		SubmodelRepository: smDatabase,
	}
	enableReferencingAASDescriptorEmbeddingSync := registrySyncConfig.SubmodelRegistryIntegration
	eventFeedModule, eventFeedErr := eventfeed.NewModule(sharedDB, common.NewEventFeedConfig(cfg))
	if eventFeedErr != nil {
		return eventFeedErr
	}
	if err = eventfeedsetup.Start(ctx, sharedDB, cfg, eventFeedModule); err != nil {
		return err
	}
	defer eventFeedModule.Stop()
	eventFeedModule.StartRetentionLoop(ctx)
	eventFeedModule.StartPublishLoop(ctx)

	smSvc := aasenvironment.NewCustomSubmodelRepositoryServiceWithAASDescriptorEmbeddingSync(
		api.NewSubmodelRepositoryAPIAPIService(ctx, *smDatabase, asyncJobManager),
		persistence,
		registrySyncConfig,
		enableReferencingAASDescriptorEmbeddingSync,
	)
	smSvc.SetEventFeed(eventFeedModule)
	smCtrl := openapi.NewSubmodelRepositoryAPIAPIController(smSvc, "", cfg.Server.StrictVerification)

	serializationSvc := api.NewSerializationAPIAPIService()
	serializationCtrl := openapi.NewSerializationAPIAPIController(serializationSvc, "")

	// ==== Description Service ====
	descSvc := api.NewDescriptionAPIAPIService()
	descCtrl := openapi.NewDescriptionAPIAPIController(descSvc)
	base := common.NormalizeBasePath(cfg.Server.ContextPath)

	// === Protected API Subrouter ===
	apiRouter := chi.NewRouter()
	conditionalGuard := common.NewConditionalGuard(cfg)
	common.ConfigureAPIRouter(apiRouter, "SubmodelRepositoryService")

	// Apply OIDC + ABAC once for all repository endpoints
	var claimsMiddleware []func(http.Handler) http.Handler
	if cfg.General.EnableCustomMiddlewareHeaderInjection {
		claimsMiddleware = append(claimsMiddleware, auth.EdcBpnHeaderMiddleware)
	}
	abacRepo, rebacRuntime, err := rebac.SetupSecurity(ctx, cfg, apiRouter, sharedDB, "submodelrepositoryservice", claimsMiddleware...)
	if err != nil {
		return err
	}
	registerRepositoryAdmissions(rebacRuntime, abacRepo, smDatabase, strictControl)
	closeManagers, err := bindSecurityManagers(poolCtx, cfg, sharedDB, strictControl, rebacRuntime, abacRepo)
	if err != nil {
		return err
	}
	defer closeManagers()
	versioningGuard := history.NewMutationCoverageGuard(apiRouter)
	versioningGuard.Exempt(http.MethodPost, "/verify")
	apiRouter.Use(versioningGuard.Middleware)
	apiRouter.Use(history.AuditContextMiddleware(cfg))
	abacpolicy.ExemptManagementMutationRoutesIfEnabled(cfg, versioningGuard, "submodelrepositoryservice")
	abacpolicy.RegisterManagementRoutesIfEnabled(cfg, apiRouter, abacRepo, "submodelrepositoryservice")
	rebac.ExemptManagementMutationRoutes(versioningGuard, rebacRuntime, rebac.KindSubmodel)
	rebac.RegisterManagementRoutes(apiRouter, rebacRuntime, rebac.KindSubmodel)
	if cfg.Server.VerificationEndpointAvailable {
		stager := binarycontent.NewStager(sharedDB)
		if cfg.PolicyEnforcementEnabled {
			verify := common.VerificationHandler(cfg, stager)
			apiRouter.Method(http.MethodPost, common.VerificationPath, smDatabase.ProtectedRoute(http.MethodPost, common.VerificationPath, verify))
		} else {
			common.AddVerificationEndpoint(apiRouter, cfg, stager)
		}
	}

	for operation, rt := range smCtrl.Routes() {
		versioningGuard.ClassifyRoute(operation, rt.Method, rt.Pattern)
		apiRouter.Method(rt.Method, rt.Pattern, conditionalGuard.Wrap(rt.Pattern, smDatabase.ProtectedRoute(rt.Method, rt.Pattern, rt.HandlerFunc)))
	}
	for operation, rt := range serializationCtrl.Routes() {
		versioningGuard.ClassifyRoute(operation, rt.Method, rt.Pattern)
		apiRouter.Method(rt.Method, rt.Pattern, conditionalGuard.Wrap(rt.Pattern, smDatabase.ProtectedRoute(rt.Method, rt.Pattern, rt.HandlerFunc)))
	}
	for operation, rt := range descCtrl.Routes() {
		versioningGuard.ClassifyRoute(operation, rt.Method, rt.Pattern)
		apiRouter.Method(rt.Method, rt.Pattern, conditionalGuard.Wrap(rt.Pattern, smDatabase.ProtectedRoute(rt.Method, rt.Pattern, rt.HandlerFunc)))
	}

	eventFeedModule.RegisterRoutes(apiRouter)
	if err = smDatabase.MountRetainedEventFeed(cfg, apiRouter); err != nil {
		return err
	}

	// Mount protected API under base path
	r.Mount(base, apiRouter)

	addr := common.ServerAddress(cfg.Server)
	slog.InfoContext(ctx, "HTTP server starting", "address", addr, "context_path", cfg.Server.ContextPath)

	// submodelrepository.TestNewSubmodelHandler(smDatabase)

	return common.RunHTTPServer(ctx, "SMREPO", cfg.Server, r)
}

func loadSigningKeys(ctx context.Context, cfg *common.Config) (*rsa.PrivateKey, jws.SigningOptions) {
	var err error
	var privateKey *rsa.PrivateKey
	if cfg.JWS.PrivateKeyPath != "" {
		privateKey, err = jws.LoadPrivateKey(cfg.JWS.PrivateKeyPath)
		if err != nil {
			slog.WarnContext(ctx, "JWS private key unavailable; signed endpoints are disabled", "error.code", "SMREPOSITORY-JWS-LOADKEY", "error", err)
		} else {
			slog.InfoContext(ctx, "JWS private key loaded")
		}
	}
	signingOptions, err := jws.LoadSigningOptions(cfg.JWS.CertificateChainPath)
	if err != nil {
		slog.WarnContext(ctx, "JWS certificate chain unavailable; x5c headers are disabled", "error.code", "SMREPOSITORY-JWS-LOADCHAIN", "error", err)
	}

	return privateKey, signingOptions
}

func repositoryPoolContext(ctx context.Context, cfg *common.Config) (context.Context, error) {
	if !cfg.PolicyEnforcementEnabled {
		return ctx, nil
	}
	if cfg.Postgres.Reader != nil {
		return nil, fmt.Errorf("SMREPO-ENFORCEMENT-REPLICA replica reads require the dedicated protected reader DSN")
	}
	if cfg.Eventing.Feed.Enabled || cfg.Eventing.TransportsEnabled() {
		return nil, fmt.Errorf("SMREPO-ENFORCEMENT-EVENTS Event Feed and event transport workers require separate qualification")
	}
	return common.WithEnforcementDatabaseBinding(ctx), nil
}

func openProtectedRepositoryStorage(ctx context.Context, cfg *common.Config, backend *persistencepostgresql.SubmodelDatabase,
	legacyJobs *asyncjob.Manager,
) (func(), *asyncjob.Manager, error) {
	closePools, err := backend.OpenProtectedOperations(ctx, cfg, "submodelrepositoryservice")
	if err != nil {
		return nil, nil, err
	}
	operationJobs, err := api.NewProtectedAsyncJobManager(ctx, backend)
	if err != nil {
		closePools()
		return nil, nil, err
	}
	if operationJobs != nil {
		return closePools, operationJobs, nil
	}
	return closePools, legacyJobs, nil
}

func registerRepositoryAdmissions(runtime *rebac.Runtime, repo *abacpolicy.Repository, backend *persistencepostgresql.SubmodelDatabase, strict bool) {
	runtime.SetPointReadAdmission(backend.PointReadAdmission(), strict)
	runtime.SetGuardedAdmission(http.MethodGet, "/serialization", backend.SerializationAdmission())
	registerOperationDispatchAdmission(runtime, backend)
	if backend.UsesProtectedReader() {
		runtime.RegisterSubmodelPages()
		runtime.RegisterIdentifierPage("/query/submodels")
		if repo != nil {
			repo.RegisterIdentifierAdmission("/query/submodels")
		}
	}
	runtime.SetGuardedAdmission(http.MethodPost, "/submodels", backend.CreateAdmission())
	runtime.SetGuardedAdmission(http.MethodPost, auth.SubmodelElementFullPagePattern, backend.ElementAppendAdmission())
	runtime.SetGuardedAdmission(http.MethodPost, auth.SubmodelElementItemPattern, backend.ElementAppendAdmission())
	runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelResourcePattern, backend.DeleteAdmission())
	runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelElementItemPattern+"/attachment", backend.FileAttachmentDeleteAdmission())
	runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelElementItemPattern+"/attachment", backend.FileAttachmentPutAdmission())
	runtime.SetGuardedAdmission(http.MethodDelete, auth.SubmodelElementItemPattern, backend.ElementDeleteAdmission())
	runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelResourcePattern, backend.PutAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelRootValuePattern, backend.ValueUpdateAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern+"/$value", backend.PropertyPointUpdateAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern+"/$metadata", backend.ElementMetadataUpdateAdmission())
	runtime.SetGuardedAdmission(http.MethodPut, auth.SubmodelElementItemPattern, backend.NamedElementWriteAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelElementItemPattern, backend.NamedElementWriteAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelMetadataPattern, backend.MetadataUpdateAdmission())
	runtime.SetGuardedAdmission(http.MethodPatch, auth.SubmodelResourcePattern, backend.MetadataUpdateAdmission())
}

func registerOperationDispatchAdmission(runtime *rebac.Runtime, backend *persistencepostgresql.SubmodelDatabase) {
	for _, pattern := range auth.ProtectedInvokePatterns(false) {
		runtime.SetGuardedAdmission(http.MethodPost, pattern, backend.OperationDispatchAdmission())
	}
	if backend.UsesProtectedWriter() {
		submit, poll := auth.ProtectedAsyncOperationPatterns(false)
		for _, pattern := range submit {
			runtime.SetGuardedAdmission(http.MethodPost, pattern, backend.OperationDispatchAdmission())
		}
		for _, pattern := range poll {
			runtime.SetGuardedAdmission(http.MethodGet, pattern, backend.OperationDispatchAdmission())
		}
	}
}

func startRepositoryStorage(ctx context.Context, cfg *common.Config, db *sql.DB) (bool, *asyncjob.Manager, error) {
	strict, err := common.StrictRelationshipControl(ctx, cfg, db)
	if err != nil {
		return false, nil, err
	}
	if cfg.PolicyEnforcementEnabled && !strict {
		return false, nil, fmt.Errorf("SMREPO-ENFORCEMENT-CONTROLLER a restricted scoped controller is required")
	}
	applyGuard, newAsync := history.ApplyPostgresGuardConfig, api.NewAsyncJobManager
	if strict {
		applyGuard, newAsync = history.ApplyScopedPostgresGuardConfig, api.NewPassiveAsyncJobManager
	}
	if err = applyGuard(ctx, db); err != nil {
		return false, nil, err
	}
	manager, err := newAsync(ctx, db)
	if err != nil {
		slog.ErrorContext(ctx, "async job persistence initialization failed", "error.code", "SMREPOSITORY-ASYNCJOB-INIT", "error", err)
	}
	return strict, manager, err
}

func bindSecurityManagers(ctx context.Context, cfg *common.Config, db *sql.DB, strict bool, runtime *rebac.Runtime, repo *abacpolicy.Repository) (func(), error) {
	closeManager, err := bindManagement(ctx, cfg, db, strict, runtime)
	if err != nil {
		return nil, err
	}
	closePolicyAdmin, err := bindPolicyAdmin(ctx, cfg, repo)
	if err != nil {
		closeManager()
		return nil, err
	}
	return func() {
		closePolicyAdmin()
		closeManager()
	}, nil
}

func bindPolicyAdmin(ctx context.Context, cfg *common.Config, repo *abacpolicy.Repository) (func(), error) {
	if !repo.LimitedManagement() {
		return func() {}, nil
	}
	admin, err := dbpolicy.OpenPolicyAdmin(ctx, cfg, "submodelrepositoryservice")
	if err != nil {
		return nil, err
	}
	if admin == nil {
		return nil, fmt.Errorf("SMREPO-ENFORCEMENT-POLICYADMIN scoped policy administration login required")
	}
	repo.BindPolicyAdministration(admin)
	return func() { _ = admin.Close() }, nil
}

func bindManagement(ctx context.Context, cfg *common.Config, db *sql.DB, strict bool, runtime *rebac.Runtime) (func(), error) {
	manager, err := dbpolicy.OpenManager(ctx, cfg, "submodelrepositoryservice", db)
	if err != nil {
		return nil, err
	}
	if manager == nil {
		if strict && cfg.ReBAC.Enabled {
			return nil, fmt.Errorf("SMREPO-ENFORCEMENT-MANAGER strict ReBAC control requires a separately bound manager")
		}
		return func() {}, nil
	}
	runtime.SetManagementBinder(manager)
	return func() { _ = manager.Close() }, nil
}

func main() {
	ctx, stop := common.SignalContext()
	// load config path from flag
	configPath := ""
	flag.StringVar(&configPath, "config", "", "Path to config file")
	flag.Parse()

	if err := runServer(ctx, configPath); err != nil {
		slog.ErrorContext(ctx, "server stopped", "error.code", "SMREPOSITORY-MAIN-RUNSERVER", "error", err)
		stop()
		os.Exit(1)
	}
	stop()
}
