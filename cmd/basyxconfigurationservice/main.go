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

// Package main implements the BaSyx configuration service binary.
package main

import (
	"flag"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
)

func main() {
	ctx, stop := common.SignalContext()

	configPath := ""
	databaseSchema := ""
	customPatchPath := ""
	previousAdminsPath := ""
	publisherService := ""
	requestKeyChangePath := ""
	flag.StringVar(&configPath, "config", "", "Path to config file")
	flag.StringVar(&databaseSchema, "databaseSchema", "", "Path to Database Schema file")
	flag.StringVar(&customPatchPath, "customPatchPath", "", "Path to Database Schema Patch files")
	flag.StringVar(&previousAdminsPath, "publish-rebac-administrators-from", "", "Rotate the configured scope from the previous issuer-qualified administrator list in this JSON file")
	flag.StringVar(&publisherService, "publish-startup-policy-for", "", "Apply the nominated service's startup policy using its configuration and publisher credential")
	flag.StringVar(&requestKeyChangePath, "change-request-binding-key", "", "Rotate or revoke a protected login signing key using a JSON file")
	flag.Parse()

	cfg, err := common.LoadConfig(configPath)
	if err != nil {
		slog.Error(
			"failed to load configuration",
			"service.name", "basyxconfigurationservice",
			"error.code", "BASYXCFG-MAIN-LOADCONFIG",
			"error", err,
		)
		stop()
		os.Exit(1)
	}
	if _, err = common.ConfigureLogging(cfg, "basyxconfigurationservice", configPath, os.Stderr); err != nil {
		slog.Error(
			"failed to configure logging",
			"service.name", "basyxconfigurationservice",
			"error.code", "BASYXCFG-MAIN-CONFIGLOGGING",
			"error", err,
		)
		stop()
		os.Exit(1)
	}

	if multipleOperations(publisherService, previousAdminsPath, requestKeyChangePath) {
		slog.Error("Choose a single configuration service operation", "error.code", "BASYXCFG-MAIN-OPERATIONS")
		stop()
		os.Exit(1)
	}

	if requestKeyChangePath != "" {
		version, changeErr := sequences.ChangeRequestBindingKey(ctx, cfg, requestKeyChangePath)
		stop()
		if changeErr != nil {
			slog.Error("Request binding key change failed", "error.code", "BASYXCFG-MAIN-KEYCHANGE", "error", changeErr)
			os.Exit(1)
		}
		slog.Info("Request binding key change complete", "key.version", version)
		return
	}

	if publisherService != "" {
		err = abacpolicy.PublishStartupPolicy(ctx, cfg, publisherService)
		stop()
		if err != nil {
			slog.Error("Startup policy publication failed", "error.code", "BASYXCFG-MAIN-STARTUPPOLICY", "error", err)
			os.Exit(1)
		}
		slog.Info("Service startup policy initialization complete", "service", publisherService)
		return
	}

	if previousAdminsPath != "" {
		err = sequences.PublishReBACAdministrators(ctx, cfg, previousAdminsPath)
		stop()
		if err != nil {
			slog.Error("ReBAC administrator publication failed", "error.code", "BASYXCFG-MAIN-ADMINPUBLISHER", "error", err)
			os.Exit(1)
		}
		slog.Info("Scoped ReBAC administrator publication complete")
		return
	}

	patchBasePath := "/app/patches"
	if customPatchPath != "" {
		patchBasePath = customPatchPath
	}

	execCtx := &sequences.ExecutionContext{Context: ctx, Config: cfg}
	schemInit := basyxconfigurationservice.NewSchemaInitializer()
	schemInit.Register(sequences.NewDatabaseConnection(execCtx))
	schemInit.Register(sequences.NewSystemTable(execCtx))
	schemInit.Register(sequences.NewSchemaUpload(execCtx, databaseSchema))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_0_1.sql"), "v1.0.1"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_0_2.sql"), "v1.0.2"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_0.sql"), "v1.1.0"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_1.sql"), "v1.1.1"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_2.sql"), "v1.1.2"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_3.sql"), "v1.1.3"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_4.sql"), "v1.1.4"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_5.sql"), "v1.1.5"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_6.sql"), "v1.1.6"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_7.sql"), "v1.1.7"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_8.sql"), "v1.1.8"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_9.sql"), "v1.1.9"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_10.sql"), "v1.1.10"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_11.sql"), "v1.1.11"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_12.sql"), "v1.1.12"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_13.sql"), "v1.1.13"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_14.sql"), "v1.1.14"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_15.sql"), "v1.1.15"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_16.sql"), "v1.1.16"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_17.sql"), "v1.1.17"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_18.sql"), "v1.1.18"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_1_19.sql"), "v1.1.19"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_0.sql"), "v1.2.0"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_1.sql"), "v1.2.1"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_2.sql"), "v1.2.2"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_3.sql"), "v1.2.3"))
	schemInit.Register(sequences.NewEnforcementPrototypeCheck(execCtx))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_4.sql"), "v1.2.4"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_5.sql"), "v1.2.5"))
	schemInit.Register(sequences.NewSchemaPatch(execCtx, filepath.Join(patchBasePath, "1_2_6.sql"), common.CURRENT_DATABASE_VERSION))

	schemInit.Register(sequences.NewEnforcementMigration(execCtx, os.Getenv("RLS_PV_MIGRATION_PATH"), os.Getenv("RLS_PV_BINDING_KEYS_PATH")))

	if err = schemInit.Execute(); err != nil {
		slog.Error("configuration failed", "error.code", "BASYXCFG-MAIN-EXECUTE", "error", err)
		stop()
		os.Exit(1)
	}

	if execCtx.DB != nil {
		_ = execCtx.DB.Close()
	}

	slog.Info("BaSyx configuration completed successfully")
	stop()
}

func multipleOperations(values ...string) bool {
	active := 0
	for _, value := range values {
		if value != "" {
			active++
		}
	}
	return active > 1
}
