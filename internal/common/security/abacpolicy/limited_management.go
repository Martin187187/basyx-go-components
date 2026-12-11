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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// PolicyAdministrationBinder binds an operation to the independent scope-bound policy administration login.
type PolicyAdministrationBinder interface {
	BeginDraftAction(context.Context, int64, string) (*sql.Tx, error)
	BeginDraftImport(context.Context, string) (*sql.Tx, error)
	BeginDraftEdit(context.Context, int64) (*sql.Tx, error)
	BindDraftEdit(context.Context, *sql.Tx, int64, string) error
	BeginPolicyInspection(context.Context, int64) (*sql.Tx, error)
}

// BindPolicyAdministration installs the policy administration login before HTTP handlers are mounted.
func (r *Repository) BindPolicyAdministration(b PolicyAdministrationBinder) { r.adminBinder = b }

// LimitedManagement reports that this process requires a separate PostgreSQL policy administration login.
func (r *Repository) LimitedManagement() bool { return r != nil && r.limitedManagement }

func (r *Repository) configureManagement(ctx context.Context, cfg *common.Config, service string) error {
	requested := strings.TrimSpace(os.Getenv("RLS_PV_POLICY_ADMIN_DSN")) != "" || strings.TrimSpace(os.Getenv("RLS_PV_POLICY_ADMIN_BINDING_KEY_FILE")) != ""
	if !cfg.PolicyEnforcementEnabled || !requested {
		return checkManagementWriter(ctx, cfg, r.db)
	}
	if service != "submodelrepositoryservice" || !cfg.ABAC.ManagementAPI.Enabled {
		return fmt.Errorf("ABACPOLICY-ADMIN-PROFILE scoped action requires the opted-in Submodel service")
	}
	if err := common.RequirePolicyFollower(ctx, r.db, r.serviceScope); err != nil {
		return fmt.Errorf("ABACPOLICY-ADMIN-CONTROL: %w", err)
	}
	r.limitedManagement = true
	return nil
}

func registerLimitedManagement(r chi.Router, repo *Repository) {
	unavailable := func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-ROUTE management operation has no protected database implementation"))
	}
	r.Get(managementActivePath, activePolicyHandler(repo))
	r.Get(managementActiveRulesPath, activePolicyRulesHandler(repo))
	r.Route(managementBasePath, func(router chi.Router) {
		for _, route := range managementRoutes {
			handler := unavailable
			if route.signedOperation {
				handler = route.handler(repo)
			}
			router.Method(route.method, route.pattern, http.HandlerFunc(handler))
		}
	})
}

func (r *Repository) changeBoundDraft(ctx context.Context, id int64, action string, apply func(context.Context, *sql.Tx, int64) (PolicyVersion, error)) (*PolicyVersion, error) {
	if r.adminBinder == nil {
		return nil, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-BINDER restricted policy administration is unavailable")
	}
	tx, err := r.adminBinder.BeginDraftAction(ctx, id, action)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	row, err := apply(ctx, tx, id)
	if err != nil {
		return nil, policyAdministrationError(err)
	}
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("ABACPOLICY-ADMIN-COMMIT: %w", err)
	}
	return &row, nil
}

func readActivatedVersion(ctx context.Context, tx *sql.Tx, id int64) (PolicyVersion, error) {
	return readBoundVersion(ctx, tx, goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.activate_policy_draft", id)))
}

func readRejectedVersion(ctx context.Context, tx *sql.Tx, id int64) (PolicyVersion, error) {
	return readBoundVersion(ctx, tx, goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.reject_policy_draft", id)))
}

func (r *Repository) cloneBoundVersion(ctx context.Context, tx *sql.Tx, id int64) (PolicyVersion, error) {
	expected, err := r.materializeBoundSource(ctx, tx, id, "basyx_enforcement.policy_clone_source", "ABACPOLICY-CLONE-MATERIALIZE")
	if err != nil {
		return PolicyVersion{}, err
	}
	return readBoundVersion(ctx, tx, goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.clone_policy_draft", id, expected)))
}

func (r *Repository) materializeBoundSource(ctx context.Context, tx *sql.Tx, id int64, source, errorCode string) (string, error) {
	dialect := goqu.Dialect("postgres")
	raw, err := selectPolicyDocument(ctx, tx, dialect.Select(goqu.Func(source, id)))
	if err != nil {
		return "", err
	}
	materialized, err := auth.MaterializeABACPolicy(raw, r.apiRouter, r.basePath)
	if err != nil {
		return "", common.NewErrBadRequest(errorCode + " " + err.Error())
	}
	expected, err := materializationDocument(materialized)
	if err != nil {
		return "", fmt.Errorf("ABACPOLICY-ADMIN-ENCODE: %w", err)
	}
	return expected, nil
}

func selectPolicyDocument(ctx context.Context, tx *sql.Tx, ds *goqu.SelectDataset) ([]byte, error) {
	q, args, err := ds.Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("ABACPOLICY-ADMIN-DOCUMENTQUERY: %w", err)
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, sql.ErrNoRows
	}
	return raw, nil
}

func (r *Repository) validateBoundDraft(ctx context.Context, id int64) (ValidationResult, error) {
	if r.adminBinder == nil {
		return ValidationResult{}, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-BINDER restricted policy administration is unavailable")
	}
	tx, err := r.adminBinder.BeginDraftAction(ctx, id, "validate")
	if err != nil {
		return ValidationResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	ds := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.validate_policy_draft", id))
	raw, err := selectPolicyDocument(ctx, tx, ds)
	if err != nil {
		return ValidationResult{}, policyAdministrationError(err)
	}
	var result ValidationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return ValidationResult{}, fmt.Errorf("ABACPOLICY-VALIDATE-DECODE: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return ValidationResult{}, fmt.Errorf("ABACPOLICY-VALIDATE-COMMIT: %w", err)
	}
	return result, nil
}

func (r *Repository) importBoundDraft(ctx context.Context, materialized auth.MaterializedABACPolicy, sourceRef string, activate bool) (*PolicyVersion, error) {
	if activate && history.ActiveConfig().EvidenceEnabled {
		return nil, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-EVIDENCE policy activation evidence requires a qualified recorder")
	}
	if len(materialized.Rules) == 0 {
		return nil, common.NewErrBadRequest("ABACPOLICY-RULES-EMPTY policy must contain at least one rule")
	}

	if r.adminBinder == nil {
		return nil, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-BINDER restricted policy administration is unavailable")
	}
	payload, err := encodeBoundDraft(materialized, sourceRef, "", activate)
	if err != nil {
		return nil, err
	}
	tx, err := r.adminBinder.BeginDraftImport(ctx, payload)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	ds := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.import_policy_draft", payload))
	version, err := readBoundVersion(ctx, tx, ds)
	if err != nil {
		return nil, policyAdministrationError(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("ABACPOLICY-IMPORT-COMMIT: %w", err)
	}
	if activate {
		r.verifyRevision(ctx)
	}
	return &version, nil
}

func encodeBoundDraft(materialized auth.MaterializedABACPolicy, sourceRef, baseHash string, activate bool) (string, error) {
	document, err := materializationDocument(materialized)
	if err != nil {
		return "", fmt.Errorf("ABACPOLICY-ADMIN-ENCODE: %w", err)
	}
	payload, err := json.Marshal(struct {
		Document  json.RawMessage `json:"document"`
		RawHash   string          `json:"rawHash"`
		SourceRef string          `json:"sourceRef,omitempty"`
		BaseHash  string          `json:"baseHash,omitempty"`
		Activate  bool            `json:"activate,omitempty"`
	}{Document: json.RawMessage(document), RawHash: materialized.RawPolicyHash, SourceRef: strings.TrimSpace(sourceRef), BaseHash: baseHash, Activate: activate})
	if err != nil {
		return "", fmt.Errorf("ABACPOLICY-ADMIN-ENVELOPE: %w", err)
	}
	return string(payload), nil
}

func (r *Repository) editBoundDraft(ctx context.Context, id int64, mutate draftEdit) (*PolicyVersion, error) {
	if r.adminBinder == nil {
		return nil, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-BINDER restricted policy administration is unavailable")
	}
	tx, err := r.adminBinder.BeginDraftEdit(ctx, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	after, err := r.replaceBoundDraft(ctx, tx, id, mutate)
	if err != nil {
		return nil, policyAdministrationError(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("ABACPOLICY-DRAFT-COMMIT: %w", err)
	}
	return &after, nil
}

func (r *Repository) replaceBoundDraft(ctx context.Context, tx *sql.Tx, id int64, mutate draftEdit) (PolicyVersion, error) {
	dialect := goqu.Dialect("postgres")
	before, err := readBoundVersion(ctx, tx, dialect.From(goqu.Func("basyx_enforcement.policy_edit_source", id)))
	if err != nil {
		return PolicyVersion{}, err
	}
	materialized, err := r.materializeDraftEdit(before, mutate)
	if err != nil {
		return PolicyVersion{}, err
	}
	payload, err := encodeBoundDraft(materialized, "", before.ConfiguredPolicyHash, false)
	if err != nil {
		return PolicyVersion{}, err
	}
	if err := r.adminBinder.BindDraftEdit(ctx, tx, id, payload); err != nil {
		return PolicyVersion{}, err
	}
	return readBoundVersion(ctx, tx, dialect.From(goqu.Func("basyx_enforcement.replace_policy_draft", id, payload)))
}

func readBoundVersion(ctx context.Context, tx *sql.Tx, ds *goqu.SelectDataset) (PolicyVersion, error) {
	q, args, err := ds.Select(policyVersionColumns()...).Prepared(true).ToSQL()
	if err != nil {
		return PolicyVersion{}, fmt.Errorf("ABACPOLICY-ADMIN-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return PolicyVersion{}, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return PolicyVersion{}, err
		}
		return PolicyVersion{}, sql.ErrNoRows
	}
	return scanPolicyVersion(rows)
}

func policyAdministrationError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return common.NewErrNotFound("ABACPOLICY-GET-NOTFOUND policy version not found")
	}
	if common.IsErrBadRequest(err) {
		return err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "42501" && pg.Message == "ENFORCEMENT-POLICYADMIN-DENIED":
			return common.NewErrDenied("ABACPOLICY-ADMIN-DENIED access denied")
		case pg.Code == "P0001" && pg.Message == "ENFORCEMENT-POLICYADMIN-IMMUTABLE":
			return common.NewErrConflict("ABACPOLICY-REJECT-IMMUTABLE only staged policy versions can be rejected")
		case pg.Code == "P0001" && pg.Message == "ENFORCEMENT-POLICYADMIN-EDITIMMUTABLE":
			return common.NewErrConflict("ABACPOLICY-DRAFT-IMMUTABLE only staged policy versions are editable")
		case pg.Code == "P0001" && pg.Message == "ENFORCEMENT-POLICYADMIN-EDITSTALE":
			return common.NewErrConflict("ABACPOLICY-DRAFT-STALE draft changed before it could be saved")
		case pg.Code == "P0001" && pg.Message == "ENFORCEMENT-POLICYADMIN-ACTIVATEIMMUTABLE":
			return common.NewErrConflict("ABACPOLICY-ACTIVATE-IMMUTABLE only staged policy versions can be activated")
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-POLICYADMIN-ACTIVATEMATERIALIZE":
			return common.NewErrBadRequest("ABACPOLICY-ACTIVATE-MATERIALIZE " + pg.Detail)
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-POLICYADMIN-ACTIVATECOMPILE":
			return common.NewErrBadRequest("ABACPOLICY-ACTIVATE-DATABASE " + pg.Detail)
		case pg.Code == "0A000" && pg.Message == "ENFORCEMENT-POLICYADMIN-ACTIVATEEVIDENCE":
			return common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-EVIDENCE policy activation evidence requires a qualified recorder")
		case pg.Code == "P0001" && pg.Message == "ENFORCEMENT-POLICYADMIN-VALIDATEIMMUTABLE":
			return common.NewErrConflict("ABACPOLICY-VALIDATE-IMMUTABLE only staged policy versions can be validated")
		case pg.Code == "0A000" && pg.Message == "ENFORCEMENT-POLICYADMIN-VALIDATEMATERIALIZATION":
			return common.NewErrServiceUnavailable("ABACPOLICY-VALIDATE-SOURCE the staged source and materialization require trusted verification")
		case pg.Code == "0A000" && pg.Message == "ENFORCEMENT-POLICYADMIN-CLONEMATERIALIZATION":
			return common.NewErrServiceUnavailable("ABACPOLICY-CLONE-SOURCE stored policy materialization differs from the configured source")
		case pg.Code == "0A000" && pg.Message == "ENFORCEMENT-POLICYADMIN-FORMULA":
			return common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-FORMULA field-dependent policy administration is unqualified")
		}
	}
	return common.NewInternalServerError("ABACPOLICY-ADMIN-DATABASE failed to complete the policy action")
}

func (r *Repository) listBoundRules(ctx context.Context, version int64) ([]PolicyRule, error) {
	ds := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.read_policy_rules")).
		Select(policyRuleColumns()...).Order(goqu.C("rule_index").Asc())
	return inspectPolicyRows(ctx, r, version, ds, collectPolicyRules)
}

func (r *Repository) boundVersions(ctx context.Context, version int64) ([]PolicyVersion, error) {
	ds := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.read_policy_versions")).
		Select(policyVersionColumns()...).Order(goqu.C("created_at").Desc(), goqu.C("version_id").Desc())
	return inspectPolicyRows(ctx, r, version, ds, collectPolicyVersions)
}

func (r *Repository) boundVersion(ctx context.Context, version int64) (PolicyVersion, error) {
	versions, err := r.boundVersions(ctx, version)
	if err != nil {
		return PolicyVersion{}, err
	}
	if len(versions) == 0 {
		return PolicyVersion{}, common.NewErrNotFound("ABACPOLICY-GET-NOTFOUND policy version not found")
	}
	if len(versions) != 1 {
		return PolicyVersion{}, common.NewInternalServerError("ABACPOLICY-ADMIN-TARGET expected one policy version")
	}
	return versions[0], nil
}

func inspectPolicyRows[T any](ctx context.Context, r *Repository, version int64, ds *goqu.SelectDataset, collect func(*sql.Rows) (T, error)) (T, error) {
	var zero T
	if r.adminBinder == nil {
		return zero, common.NewErrServiceUnavailable("ABACPOLICY-ADMIN-BINDER restricted policy administration is unavailable")
	}
	tx, err := r.adminBinder.BeginPolicyInspection(ctx, version)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback() }()
	q, args, err := ds.Prepared(true).ToSQL()
	if err != nil {
		return zero, fmt.Errorf("ABACPOLICY-ADMIN-READQUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return zero, policyAdministrationError(err)
	}
	result, err := collect(rows)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, fmt.Errorf("ABACPOLICY-ADMIN-READCOMMIT: %w", err)
	}
	return result, nil
}
