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

package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/rlspv"
	"github.com/go-chi/chi/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func databaseAuthorizationEnabled() (bool, error) {
	value := strings.TrimSpace(os.Getenv("RLS_PV_ENABLED"))
	if value == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("SMREPO-RLS-CONFIG invalid RLS_PV_ENABLED")
	}
	return enabled, nil
}

func runDatabaseAuthorizedServer(ctx context.Context, cfg *common.Config) error {
	issuer, audience := strings.TrimSpace(os.Getenv("RLS_PV_ISSUER")), strings.TrimSpace(os.Getenv("RLS_PV_AUDIENCE"))
	if issuer == "" || audience == "" {
		return fmt.Errorf("SMREPO-RLS-OIDC issuer and audience are required")
	}
	reader, err := openDatabaseAuthorizationPool(ctx, "RLS_PV_READER_DSN")
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()
	broker, err := openDatabaseAuthorizationPool(ctx, "RLS_PV_BROKER_DSN")
	if err != nil {
		return err
	}
	defer func() { _ = broker.Close() }()
	store, err := rlspv.NewStore(ctx, reader, broker)
	if err != nil {
		return err
	}
	verifier, err := auth.NewOIDC(ctx, auth.OIDCSettings{
		Providers: []auth.OIDCProviderSettings{{Issuer: issuer, Audience: audience}},
	})
	if err != nil {
		return err
	}
	router := chi.NewRouter()
	router.Use(common.ConfigMiddleware(cfg))
	common.AddCors(router, cfg)
	common.AddHealthEndpoint(router, cfg)
	router.Mount(common.NormalizeBasePath(cfg.Server.ContextPath), rlspv.NewHandler(store, verifier))
	return common.RunHTTPServer(ctx, "SMREPO", cfg.Server, router)
}

func openDatabaseAuthorizationPool(ctx context.Context, variable string) (*sql.DB, error) {
	dsn := os.Getenv(variable)
	if dsn == "" {
		return nil, fmt.Errorf("SMREPO-RLS-DSN %s is required", variable)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("SMREPO-RLS-OPEN: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(5 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("SMREPO-RLS-PING: %w", err)
	}
	return db, nil
}
