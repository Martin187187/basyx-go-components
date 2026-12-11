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
	"fmt"
	"net/http"
	"os"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
)

// DPPFile is a single validated snapshot of the service's configured policy file.
type DPPFile struct {
	policy   auth.MaterializedABACPolicy
	document string
}

// ReadDPPFile materializes the existing policy format with the standard ABAC evaluator.
func ReadDPPFile(path string, router *chi.Mux, base string) (DPPFile, error) {
	// #nosec G304 -- the deployment operator supplies the policy path.
	raw, err := os.ReadFile(path)
	if err != nil {
		return DPPFile{}, fmt.Errorf("ABACPOLICY-DPP-READ: %w", err)
	}
	m, err := auth.MaterializeABACPolicy(raw, router, base)
	if err != nil {
		return DPPFile{}, fmt.Errorf("ABACPOLICY-DPP-MATERIALIZE: %w", err)
	}
	document, err := materializationDocument(m)
	if err != nil {
		return DPPFile{}, fmt.Errorf("ABACPOLICY-DPP-DOCUMENT: %w", err)
	}
	return DPPFile{policy: m, document: document}, nil
}

func materializationDocument(m auth.MaterializedABACPolicy) (string, error) {
	rules := make([]map[string]any, 0, len(m.Rules))
	for _, r := range m.Rules {
		rules = append(rules, map[string]any{
			"index": r.RuleIndex, "id": r.MatchedRuleID, "access": r.Access, "rights": r.Rights,
			"configured": json.RawMessage(r.ConfiguredRuleJSON), "materialized": json.RawMessage(r.MaterializedRuleJSON),
			"acl": json.RawMessage(r.ACLJSON), "attributes": json.RawMessage(r.AttributesJSON), "objects": json.RawMessage(r.ObjectsJSON),
			"formula": json.RawMessage(r.FormulaJSON), "filters": json.RawMessage(r.FiltersJSON),
			"configuredHash": r.ConfiguredRuleHash, "materializedHash": r.MaterializedRuleHash,
		})
	}
	doc, err := json.Marshal(map[string]any{"configured": json.RawMessage(m.ConfiguredPolicyJSON),
		"materialized": json.RawMessage(m.MaterializedPolicyJSON), "configuredHash": m.ConfiguredPolicyHash,
		"materializedHash": m.MaterializedPolicyHash, "rules": rules})
	return string(doc), err
}

func (f DPPFile) revision(ctx context.Context, db dbQueryer, fn, scope string) (sql.NullInt64, error) {
	var id sql.NullInt64
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func(fn, scope, goqu.Cast(goqu.V(f.document), "jsonb"))).Prepared(true).ToSQL()
	if err == nil {
		err = db.QueryRowContext(ctx, q, args...).Scan(&id)
	}
	if err != nil {
		return id, fmt.Errorf("ABACPOLICY-DPP-VERSION: %w", err)
	}
	return id, nil
}

// PrepareDPPFileTx validates the source in preflight and only publishes into an empty scope during conversion.
func (r *Repository) PrepareDPPFileTx(ctx context.Context, tx *sql.Tx, file DPPFile, path string, install, guarded bool) error {
	m := file.policy
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.reserve_dpp_file", r.serviceScope, m.ConfiguredPolicyHash, m.MaterializedPolicyHash)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-DPP-RESERVE: %w", err)
	}
	_, found, err := r.loadActivePolicyVersion(ctx, tx)
	if err != nil {
		return err
	}
	if found {
		match, err := file.revision(ctx, tx, "basyx_enforcement.matching_dpp_file", r.serviceScope)
		if err != nil {
			return err
		}
		if !match.Valid {
			return fmt.Errorf("ABACPOLICY-DPP-CONFLICT scope %q already has a different active policy or rule projection", r.serviceScope)
		}
		return nil
	}
	if !install && !guarded {
		return nil
	}
	ctx = history.ContextWithSystemAudit(ctx, history.SystemAuditOptions{
		ActorSubject: "system:abac-preconfiguration", ActorIssuer: "basyx:" + r.serviceScope,
		ClientID: "basyxconfigurationservice", Operation: "ABACPreconfiguration",
		Endpoint: "startup:dpp-file-migration", HTTPMethod: history.AuditHTTPMethodSystem, IDPrefix: "dpp-file-migration",
	})
	actor := actorFromContext(ctx, "ABACPreconfiguration", "startup:dpp-file-migration")
	v, err := r.createPolicyVersionTx(ctx, tx, m, StatusStaged, SourceTypeFile, path, actor)
	if err != nil {
		return err
	}
	if !install {
		return r.checkDPPDraft(ctx, tx, v.VersionID)
	}
	_, _, err = r.activateVersionTx(ctx, tx, v.VersionID, actor)
	return err
}

func (r *Repository) checkDPPDraft(ctx context.Context, tx *sql.Tx, id int64) error {
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.compile_policy_version", r.serviceScope, id, true)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-DPP-PREFLIGHT: %w", err)
	}
	q, args, err = goqu.Dialect("postgres").Delete(tablePolicyVersions).Where(goqu.C("version_id").Eq(id), goqu.C("status").Eq(StatusStaged)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("ABACPOLICY-DPP-PREFLIGHTCLEAN: %w", err)
	}
	return nil
}

// SetupPinnedDPPSecurity verifies the file against the authoritative revision and mounts the usual OIDC/ABAC middleware.
func SetupPinnedDPPSecurity(ctx context.Context, cfg *common.Config, router *chi.Mux, db *sql.DB, extensions auth.SecurityExtensions) error {
	_, err := SetupPinnedDPPReadSecurity(ctx, cfg, router, db, extensions)
	return err
}

// SetupPinnedDPPReadSecurity verifies the configured file and returns its matching database revision.
func SetupPinnedDPPReadSecurity(ctx context.Context, cfg *common.Config, router *chi.Mux, db *sql.DB, extensions auth.SecurityExtensions) (int64, error) {
	if db == nil {
		return 0, fmt.Errorf("ABACPOLICY-DPP-DATABASE a primary database is required")
	}
	scope, err := common.ConfiguredPolicyScope(cfg, "dppapiservice")
	if err != nil {
		return 0, err
	}
	file, err := ReadDPPFile(cfg.ABAC.ModelPath, router, cfg.Server.ContextPath)
	if err != nil {
		return 0, err
	}
	revision, err := file.revision(ctx, db, "basyx_enforcement.dpp_file_version", scope)
	if err != nil {
		return 0, err
	}
	if !revision.Valid {
		return 0, fmt.Errorf("ABACPOLICY-DPP-PIN configured file does not match the active scope revision")
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.dpp_policy_current", scope, revision.Int64)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("ABACPOLICY-DPP-VERIFY: %w", err)
	}
	verify := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var current bool
			if err := db.QueryRowContext(req.Context(), q, args...).Scan(&current); err != nil || !current {
				_ = common.WriteErrorResponse(w, common.NewErrServiceUnavailable("ABACPOLICY-DPP-REVISION active policy unavailable or changed"), http.StatusServiceUnavailable, "DPP", "Policy", "Revision")
				return
			}
			next.ServeHTTP(w, req)
		})
	}
	// Existing DPP history identifies the configured file by its original bytes.
	model := file.policy.Model.WithPolicyID(file.policy.RawPolicyHash)
	return revision.Int64, auth.SetupSecurityWithExtensions(ctx, cfg, router, model, extensions, verify)
}
