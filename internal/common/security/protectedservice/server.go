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

// Package protectedservice starts API controllers backed by scope-bound credentials.
package protectedservice

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/go-chi/chi/v5"
)

// Routes carries the scope-bound connections and router used when mounting a service.
type Routes struct {
	Policy      *abacpolicy.Repository
	Router      chi.Router
	Runtime     *rebac.Runtime
	Control     *sql.DB
	Reader      *dbpolicy.Reader
	poolContext context.Context
}

// MountDescription registers the service's generated description behind its scope-bound policy check.
func (r Routes) MountDescription(method, pattern string, handler http.HandlerFunc) error {
	if method != http.MethodGet || pattern != dbpolicy.DescriptionPath || handler == nil {
		return fmt.Errorf("ENFORCEMENT-DESCRIPTION-ROUTE generated description GET missing")
	}
	r.Router.Method(method, pattern, r.Reader.GuardDescription(r.Control, handler))
	return nil
}

// MountVerification installs the optional scoped EXECUTE operation. AASX staging
// uses the existing primary pool and remains independent of the policy read.
func (r Routes) MountVerification(cfg *common.Config, reservedConnections int) {
	if !cfg.Server.VerificationEndpointAvailable {
		return
	}
	stager := binarycontent.NewStager(r.Control)
	if reservedConnections > 0 {
		stager = common.NewConnectionReservedUploadStager(stager, r.Control.Stats().MaxOpenConnections, reservedConnections)
	}
	r.Router.Post(common.VerificationPath, r.Reader.GuardVerification(r.Control, common.VerificationHandler(cfg, stager)))
}

// MountIdentifierPage pairs the exact generated query controller with database list authorization.
func (r Routes) MountIdentifierPage(pattern string, handler model.Route) error {
	if handler.Method != http.MethodPost || handler.Pattern != pattern || handler.HandlerFunc == nil {
		return fmt.Errorf("ENFORCEMENT-ROUTES-QUERY missing configured identifier query %s", pattern)
	}
	r.RegisterIdentifierPage(pattern)
	r.Router.Method(handler.Method, pattern, handler.HandlerFunc)
	return nil
}

// RegisterIdentifierPage connects the installed identifier page to its two independent admission layers.
func (r Routes) RegisterIdentifierPage(pattern string) {
	r.Runtime.RegisterIdentifierPage(pattern)
	if r.Policy != nil {
		r.Policy.RegisterIdentifierAdmission(pattern)
	}
}

// MountConditional verifies the generated operation before applying normal HTTP validators.
func (r Routes) MountConditional(cfg *common.Config, method, pattern string, handler model.Route) error {
	if handler.Method != method || handler.Pattern != pattern || handler.HandlerFunc == nil {
		return fmt.Errorf("ENFORCEMENT-ROUTES-HANDLER missing configured operation %s %s", method, pattern)
	}
	r.Router.Method(method, pattern, common.NewConditionalGuard(cfg).Wrap(pattern, handler.HandlerFunc))
	return nil
}

// WithWriter shares one optional writer among the mounted operations and closes it on every exit.
func (r Routes) WithWriter(cfg *common.Config, service string, mount func(*dbpolicy.Writer) error) (func(), error) {
	writer, err := dbpolicy.OpenWriter(r.poolContext, cfg, service)
	if err != nil {
		return nil, err
	}
	if writer == nil {
		return nil, mount(nil)
	}
	closeWriter := func() { _ = writer.Close() }
	if err := mount(writer); err != nil {
		closeWriter()
		return nil, err
	}
	return closeWriter, nil
}

// Run starts a policy follower, mounts its supported operations and closes all pools on exit.
func Run(ctx context.Context, cfg *common.Config, service, component, metric string, mount func(Routes) (func(), error), beforeAuthorization ...func(http.Handler) http.Handler) error {
	if err := validateProfile(cfg, component); err != nil {
		return err
	}
	ctx = common.WithEnforcementDatabaseBinding(ctx)
	control, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, service, common.CURRENT_DATABASE_VERSION)
	if err != nil {
		return err
	}
	defer func() { _ = (&common.PostgresPools{Writer: control}).Close() }()
	scope, err := common.ConfiguredPolicyScope(cfg, service)
	if err != nil {
		return err
	}
	if err = common.RequirePolicyFollower(ctx, control, scope); err != nil {
		return fmt.Errorf("%s-ENFORCEMENT-CONTROLLER: %w", component, err)
	}
	if err = history.ApplyScopedPostgresGuardConfig(ctx, control); err != nil {
		return err
	}
	reader, err := dbpolicy.OpenReader(ctx, cfg, service)
	if err != nil {
		return err
	}
	if reader == nil {
		return fmt.Errorf("%s-ENFORCEMENT-READER a dedicated signed protected reader is required", component)
	}
	defer func() { _ = reader.Close() }()
	api := chi.NewRouter()
	common.ConfigureAPIRouter(api, metric)
	policies, runtime, err := rebac.SetupSecurity(ctx, cfg, api, control, service, beforeAuthorization...)
	if err != nil {
		return err
	}
	runtime.SetPointReadAdmission(func(ctx context.Context, id, element string) (bool, error) {
		return reader.HasPointReadGrant(ctx, control, id, element)
	}, true)
	api.Use(history.AuditContextMiddleware(cfg))
	closeRoutes, err := mount(Routes{Policy: policies, Router: api, Runtime: runtime, Control: control, Reader: reader, poolContext: ctx})
	if err != nil {
		return err
	}
	if closeRoutes != nil {
		defer closeRoutes()
	}
	router := chi.NewRouter()
	router.Use(common.ConfigMiddleware(cfg))
	common.AddCors(router, cfg)
	common.AddHealthEndpoint(router, cfg)
	router.Mount(common.NormalizeBasePath(cfg.Server.ContextPath), api)
	return common.RunHTTPServer(ctx, component, cfg.Server, router)
}

func validateProfile(cfg *common.Config, component string) error {
	if !cfg.ABAC.Enabled {
		return fmt.Errorf("%s-ENFORCEMENT-ABAC a scoped active policy is required", component)
	}
	if cfg.Postgres.Reader != nil {
		return fmt.Errorf("%s-ENFORCEMENT-REPLICA replica reads require the dedicated protected reader DSN", component)
	}
	if cfg.ABAC.ManagementAPI.Enabled || cfg.MCP.Enabled || len(cfg.General.AASPreconfigPaths) != 0 ||
		cfg.Eventing.Enabled || cfg.Eventing.Feed.Enabled || cfg.History.Mode != history.ModeOff || cfg.History.Evidence.Enabled {
		return fmt.Errorf("%s-ENFORCEMENT-PROFILE management, MCP, preconfiguration, history and event workers require separate qualification", component)
	}
	return nil
}
