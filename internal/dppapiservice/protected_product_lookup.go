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
// Author: Jannik Fried ( Fraunhofer IESE ), Aaron Zielstorff ( Fraunhofer IESE )

// Package dppapiservice assembles the Digital Product Passport API HTTP server.
package dppapiservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	commonmodel "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	dppapi "github.com/eclipse-basyx/basyx-go-components/pkg/dppapiservice/go"
	"github.com/go-chi/chi/v5"
)

const dppServiceName = "dppapiservice"
const dppResourceRoute = "/v1/dpps/{dppId}"
const dppHistoryRoute = "/v1/dppsByIdAndDate/{dppId}"

// ProtectedLookupRequested identifies the file-pinned DPP service with dedicated payload credentials.
func ProtectedLookupRequested(cfg *common.Config) bool {
	return cfg.PolicyEnforcementEnabled && (protectedDPPWriterRequested() || strings.TrimSpace(os.Getenv("RLS_PV_DPP_READER_DSN")) != "" || strings.TrimSpace(os.Getenv("RLS_PV_DPP_READER_BINDING_KEY_FILE")) != "")
}

func protectedDPPWriterRequested() bool {
	return strings.TrimSpace(os.Getenv("RLS_PV_DPP_WRITER_DSN")) != "" || strings.TrimSpace(os.Getenv("RLS_PV_DPP_WRITER_BINDING_KEY_FILE")) != ""
}

// RunProtectedProductLookup serves the qualified DPP operations through their scoped PostgreSQL credentials.
func RunProtectedProductLookup(ctx context.Context, cfg *common.Config) error {
	if err := validateProductLookup(cfg); err != nil {
		return err
	}
	scope, err := common.ConfiguredPolicyScope(cfg, dppServiceName)
	if err != nil {
		return err
	}
	ctx = common.WithEnforcementDatabaseBinding(ctx)
	control, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, dppServiceName, common.CURRENT_DATABASE_VERSION)
	if err != nil {
		return err
	}
	defer func() { _ = (&common.PostgresPools{Writer: control}).Close() }()
	if err = common.RequirePolicyFollower(ctx, control, scope); err != nil {
		return fmt.Errorf("DPP-READIDS-CONTROL: %w", err)
	}
	if err = history.ApplyScopedPostgresGuardConfig(ctx, control); err != nil {
		return err
	}
	reader, err := dbpolicy.OpenDPPReader(ctx, cfg)
	if err != nil {
		return err
	}
	if reader == nil {
		return fmt.Errorf("DPP-READIDS-READER restricted reader credentials required")
	}
	defer func() { _ = reader.Close() }()
	api := chi.NewRouter()
	common.ConfigureAPIRouter(api, "DPPAPIService")
	runtime, err := rebac.Setup(ctx, cfg, control)
	if err != nil {
		return err
	}
	revision, err := abacpolicy.SetupPinnedDPPReadSecurity(ctx, cfg, api, control, runtime.Extensions())
	if err != nil {
		return err
	}
	const single = "/v1/dppsByProductId/{productId}"
	admission := func(ctx context.Context) (bool, error) { return reader.HasDPPReadGrant(ctx, control, revision) }
	runtime.SetGuardedAdmission(http.MethodPost, "/v1/dppsByProductIds", admission)
	runtime.SetGuardedAdmission(http.MethodGet, single, admission)
	runtime.SetGuardedAdmission(http.MethodGet, dppResourceRoute, admission)
	runtime.SetGuardedAdmission(http.MethodGet, dppElementRoute, admission)
	api.Use(history.AuditContextMiddleware(cfg))
	const path = "/v1/dppsByProductIds"
	lookup := dppapi.ProductIDsLookupHandler(func(ctx context.Context, ids []string, limit int32, cursor string) ([]string, string, error) {
		return reader.ReadDPPProductIDs(ctx, control, revision, ids, limit, cursor)
	})
	guard := common.NewConditionalGuard(cfg)
	api.Method(http.MethodPost, path, guard.Wrap(path, lookup))
	api.Method(http.MethodGet, single, guard.Wrap(single, dppapi.ProductLookupHandler(func(ctx context.Context, id, representation string) (int, json.RawMessage, error) {
		return reader.ReadDPPByProductID(ctx, control, revision, id, representation, formatCurrentPassportSections)
	})))
	api.Method(http.MethodGet, dppResourceRoute, guard.Wrap(dppResourceRoute, dppapi.PassportByIDHandler(func(ctx context.Context, id, representation string) (int, json.RawMessage, error) {
		return reader.ReadDPPByID(ctx, control, revision, id, representation, formatCurrentPassportSections)
	})))
	api.Method(http.MethodGet, dppElementRoute, guard.Wrap(dppElementRoute, dppapi.ElementLookupHandler(func(ctx context.Context, id, element, representation string) (int, json.RawMessage, error) {
		return reader.ReadDPPElement(ctx, control, revision, id, element, representation)
	})))
	api.Method(http.MethodGet, dppHistoryRoute, dppapi.DatedPassportHandler(func(ctx context.Context, id string, date time.Time, representation dppapi.Representation) (dppapi.ImplResponse, error) {
		projection, err := reader.ReadDPPHistory(ctx, control, revision, id, date, string(representation))
		return dppapi.ComposeDatedPassport(projection.Metadata, projection.Content, projection.Compound, projection.Section, representation, err)
	}))
	writer, err := dbpolicy.OpenDPPWriter(ctx, cfg)
	if err != nil {
		return err
	}
	if writer != nil {
		defer func() { _ = writer.Close() }()
		registerDPPWrites(api, guard, cfg, runtime, writer, revision)
	}
	router := chi.NewRouter()
	router.Use(common.ConfigMiddleware(cfg))
	common.AddCors(router, cfg)
	common.AddHealthEndpoint(router, cfg)
	router.Mount(common.NormalizeBasePath(cfg.Server.ContextPath), api)
	return common.RunHTTPServer(ctx, "DPP", cfg.Server, router)
}

const dppElementRoute = dppResourceRoute + "/elements/*"

func registerDPPWrites(api *chi.Mux, guard *conditional.Guard, cfg *common.Config, runtime *rebac.Runtime, writer *dbpolicy.Writer, revision int64) {
	const collection = "/v1/dpps"
	runtime.SetGuardedAdmission(http.MethodPost, collection, func(ctx context.Context) (bool, error) {
		return writer.HasDPPCreateGrant(ctx, revision)
	})
	api.Method(http.MethodPost, collection, guard.Wrap(collection, dppapi.PassportCreateHandler(commonmodel.VerificationMode(cfg.Server.StrictVerification), func(ctx context.Context, id string, body []byte, step string, problem error) (int, error) {
		return writer.CreatePassport(ctx, revision, id, body, step, problem)
	})))
	if cfg.ReBAC.Enabled {
		runtime.SetGuardedAdmission(http.MethodDelete, dppResourceRoute, func(ctx context.Context) (bool, error) {
			return writer.HasDPPDeleteGrant(ctx, revision)
		})
	}
	api.Method(http.MethodDelete, dppResourceRoute, guard.Wrap(dppResourceRoute, dppapi.PassportDeleteHandler(func(ctx context.Context, id string) (int, error) {
		return writer.DeletePassport(ctx, revision, id)
	})))
	const elements = dppElementRoute
	if cfg.ReBAC.Enabled {
		denied := func(context.Context) (bool, error) { return false, nil }
		runtime.SetGuardedAdmission(http.MethodPatch, dppResourceRoute, denied)
		runtime.SetGuardedAdmission(http.MethodPatch, elements, func(ctx context.Context) (bool, error) { return writer.HasDPPElementUpdateGrant(ctx, revision) })
	}
	api.Method(http.MethodPatch, elements, guard.Wrap(elements, dppapi.ElementPatchHandler(func(ctx context.Context, id, element string, body []byte) (int, json.RawMessage, error) {
		return writer.PatchDPPElement(ctx, revision, id, element, body)
	})))
	api.Method(http.MethodPatch, dppResourceRoute, guard.Wrap(dppResourceRoute, dppapi.PassportPatchHandler(func(ctx context.Context, id string, body []byte) (int, json.RawMessage, error) {
		if cfg.ReBAC.Enabled {
			return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-PATCH-PROFILE relationship-authorized passport updates require a qualified member transaction")
		}
		return writer.PatchPassport(ctx, revision, id, body)
	})))
}

func validateProductLookup(cfg *common.Config) error {
	if !cfg.ABAC.Enabled || cfg.ABAC.ManagementAPI.Enabled || cfg.Postgres.Reader != nil || cfg.History.Mode != history.ModeOff ||
		cfg.History.Evidence.Enabled || cfg.Eventing.Enabled || cfg.Eventing.Feed.Enabled || cfg.General.AASRegistryIntegration || cfg.General.SubmodelRegistryIntegration {
		return fmt.Errorf("DPP-READIDS-PROFILE the file-pinned reader requires dedicated read credentials and disabled management, history, eventing and registry synchronization")
	}
	return nil
}
