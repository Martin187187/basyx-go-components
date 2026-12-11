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

package abacpolicy

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/go-chi/chi/v5"
)

func resolvePolicyFileImportMode(configuredMode string, serviceScope string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(configuredMode))
	if mode == "" {
		return defaultPolicyFileImportMode(serviceScope), nil
	}
	switch mode {
	case common.ABACPolicyFileImportAlways, common.ABACPolicyFileImportIfMissing, common.ABACPolicyFileImportNever:
		return mode, nil
	default:
		return "", common.NewErrBadRequest("ABACPOLICY-STARTUP-IMPORTMODE unsupported abac.policyFileImport " + configuredMode)
	}
}

func defaultPolicyFileImportMode(serviceScope string) string {
	if strings.EqualFold(strings.TrimSpace(serviceScope), "digitaltwinregistryservice") {
		return common.ABACPolicyFileImportAlways
	}
	return common.ABACPolicyFileImportIfMissing
}

// PublishStartupPolicy runs the nominated service's file import in a separate initialization process.
func PublishStartupPolicy(ctx context.Context, cfg *common.Config, serviceType string) error {
	if !cfg.PolicyEnforcementEnabled || !cfg.ABAC.Enabled {
		return fmt.Errorf("ABACPOLICY-PUBLISHER-CONFIG migrated ABAC enforcement is required")
	}
	scope, err := common.ConfiguredPolicyScope(cfg, serviceType)
	if err != nil {
		return err
	}
	mode, err := resolvePolicyFileImportMode(cfg.ABAC.PolicyFileImport, serviceType)
	if err != nil {
		return err
	}
	db, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, serviceType, common.CURRENT_DATABASE_VERSION)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	repo, err := NewRepository(db, scope, chi.NewRouter(), cfg.Server.ContextPath)
	if err != nil {
		return err
	}
	repo.checkRevision = true
	publisher, err := repo.mayImportStartupFile(ctx, db)
	if err != nil {
		return err
	}
	if !publisher {
		return fmt.Errorf("ABACPOLICY-PUBLISHER-LOGIN the initialization job needs the nominated startup publisher credential")
	}
	if err = history.ConfigureEvidence(ctx, cfg.History.Evidence); err != nil {
		return fmt.Errorf("ABACPOLICY-PUBLISHER-EVIDENCE: %w", err)
	}
	return initializeRepository(ctx, repo, cfg.ABAC.ModelPath, scope, mode)
}

func checkManagementWriter(ctx context.Context, cfg *common.Config, db *sql.DB) error {
	if !cfg.PolicyEnforcementEnabled || !cfg.ABAC.ManagementAPI.Enabled {
		return nil
	}
	strict, err := common.StrictRelationshipControl(ctx, cfg, db)
	if err != nil || !strict {
		return err
	}
	query, args, err := goqu.Dialect("postgres").Select(goqu.Func("has_table_privilege", "public.abac_policy_versions", "INSERT")).Prepared(true).ToSQL()
	var writer bool
	if err == nil {
		err = db.QueryRowContext(ctx, query, args...).Scan(&writer)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-STARTUP-MANAGEMENTROLE: %w", err)
	}
	if !writer {
		return fmt.Errorf("ABACPOLICY-STARTUP-MANAGEMENTROLE the management API requires a scoped policy writer")
	}
	return nil
}

func initializeRepository(ctx context.Context, repo *Repository, modelPath string, serviceScope string, mode string) error {
	if repo.checkRevision && mode != common.ABACPolicyFileImportNever {
		publisher, err := repo.mayImportStartupFile(ctx, repo.db)
		if err != nil {
			return err
		}
		if !publisher {
			return repo.RefreshActiveModel(ctx)
		}
	}
	switch mode {
	case common.ABACPolicyFileImportAlways:
		return importStartupFile(ctx, repo, modelPath, serviceScope, false)
	case common.ABACPolicyFileImportIfMissing:
		return importStartupFileIfMissing(ctx, repo, modelPath, serviceScope)
	case common.ABACPolicyFileImportNever:
		return repo.RefreshActiveModel(ctx)
	default:
		return common.NewErrBadRequest("ABACPOLICY-STARTUP-IMPORTMODE unsupported abac.policyFileImport " + mode)
	}
}

func importStartupFileIfMissing(ctx context.Context, repo *Repository, modelPath string, serviceScope string) error {
	hasActive, err := repo.HasActivePolicy(ctx)
	if err != nil {
		return err
	}
	if hasActive {
		return repo.RefreshActiveModel(ctx)
	}
	return importStartupFile(ctx, repo, modelPath, serviceScope, true)
}

func importStartupFile(ctx context.Context, repo *Repository, modelPath string, serviceScope string, onlyIfMissing bool) error {
	if strings.TrimSpace(modelPath) == "" {
		return common.NewErrBadRequest("ABACPOLICY-STARTUP-MODELPATH abac.modelPath is required for startup policy file import")
	}
	//nolint:gosec // abac.modelPath is trusted service configuration, not request input.
	data, err := os.ReadFile(modelPath)
	if err != nil {
		return common.NewInternalServerError("ABACPOLICY-STARTUP-READFILE " + err.Error())
	}
	systemCtx := history.ContextWithSystemAudit(ctx, history.SystemAuditOptions{
		ActorSubject: "system:abac-preconfiguration",
		ActorIssuer:  "basyx:" + serviceScope,
		ClientID:     serviceScope,
		Operation:    "ABACPreconfiguration",
		Endpoint:     "startup:abac-preconfiguration",
		HTTPMethod:   history.AuditHTTPMethodSystem,
		IDPrefix:     "abac-preconfiguration",
	})
	_, err = repo.importStartupPolicy(systemCtx, data, modelPath, onlyIfMissing)
	return err
}

func (r *Repository) checkStartupFileOwner(ctx context.Context, tx *sql.Tx) error {
	if !r.checkRevision {
		return nil
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.dpp_file_registered", r.serviceScope)).Prepared(true).ToSQL()
	var registered bool
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&registered)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-STARTUP-FILEOWNER: %w", err)
	}
	if registered {
		return fmt.Errorf("ABACPOLICY-STARTUP-DPPCONFLICT scope %q has a registered DPP policy; conflicting automatic file import refused", r.serviceScope)
	}
	return nil
}

func (r *Repository) mayImportStartupFile(ctx context.Context, db dbQueryer) (bool, error) {
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.may_import_startup_file", r.serviceScope)).Prepared(true).ToSQL()
	var allowed bool
	if err == nil {
		err = db.QueryRowContext(ctx, q, args...).Scan(&allowed)
	}
	if err != nil {
		return false, fmt.Errorf("ABACPOLICY-STARTUP-PUBLISHER: %w", err)
	}
	return allowed, nil
}

func (r *Repository) lockStartupImport(ctx context.Context, tx *sql.Tx) error {
	publisher, err := r.mayImportStartupFile(ctx, tx)
	if err != nil {
		return err
	}
	if !publisher {
		return fmt.Errorf("ABACPOLICY-STARTUP-FOLLOWER automatic file imports require the scoped startup publisher")
	}
	return r.lockScopePublication(ctx, tx)
}

func (r *Repository) lockScopePublication(ctx context.Context, tx *sql.Tx) error {
	if !r.checkRevision {
		return nil
	}
	key := goqu.Func("pg_catalog.hashtextextended", "basyx:abac:publication:"+r.serviceScope, int64(0))
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("pg_catalog.pg_advisory_xact_lock", key)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-PUBLICATION-LOCK: %w", err)
	}
	return nil
}
