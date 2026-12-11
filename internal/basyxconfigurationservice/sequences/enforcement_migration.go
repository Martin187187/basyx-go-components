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

package sequences

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
)

var enforcementMetadata = goqu.S("public").Table("basyxsystem")

// EnforcementMigration validates and converts scoped authorization state on the primary.
type EnforcementMigration struct {
	ctx             *ExecutionContext
	path            string
	bindingKeysPath string
}

// NewEnforcementMigration creates the configuration service cutover step.
func NewEnforcementMigration(ctx *ExecutionContext, manifestPath, bindingKeysPath string) *EnforcementMigration {
	return &EnforcementMigration{ctx: ctx, path: manifestPath, bindingKeysPath: bindingKeysPath}
}

// GetDescription identifies the cutover step in configuration-service logs.
func (*EnforcementMigration) GetDescription(_ int) string {
	return "Checking the database enforcement mode"
}

// Execute serializes conversion and resumes the recorded manifest after interruption.
func (m *EnforcementMigration) Execute(_ int) (int, error) {
	if m.ctx == nil || m.ctx.DB == nil || m.ctx.Config == nil || m.ctx.Context == nil {
		return 1, fmt.Errorf("BASYXCFG-ENFORCEMENT-CONTEXT missing configuration, database or process context")
	}
	var manifest []byte
	var digest string
	if m.ctx.Config.PolicyEnforcementEnabled && m.path != "" {
		data, err := readEnforcementManifest(m.path)
		if err != nil {
			return 1, err
		}
		manifest = data
		digest, err = common.CanonicalJSONHash(data)
		if err != nil {
			return 1, fmt.Errorf("BASYXCFG-ENFORCEMENT-DIGEST: %w", err)
		}
	}
	next, err := m.phase(manifest, digest, false)
	if err == nil && next {
		_, err = m.phase(manifest, digest, true)
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func readEnforcementManifest(path string) ([]byte, error) {
	// #nosec G304 -- deployment operator selects this local migration manifest.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("BASYXCFG-ENFORCEMENT-READMANIFEST: %w", err)
	}
	var definition map[string]json.RawMessage
	if err = json.Unmarshal(raw, &definition); err != nil || definition == nil {
		return nil, fmt.Errorf("BASYXCFG-ENFORCEMENT-MANIFEST expected a JSON object")
	}
	// Keep the original JSON until PostgreSQL validates unique keys, including nested objects.
	return raw, nil
}

type enforcementState struct {
	id     int64
	mode   string
	digest sql.NullString
}

// Preflight and conversion commit independently so a crash or a failed
// conversion keeps legacy processes fenced. Row locking serializes retries.
func (m *EnforcementMigration) phase(manifest []byte, digest string, convert bool) (bool, error) {
	ctx := m.ctx.Context
	tx, err := m.ctx.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-BEGIN: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	state, err := readEnforcementState(ctx, tx)
	if err != nil {
		return false, err
	}
	if len(manifest) > 0 {
		if err := validateUniqueManifest(ctx, tx, manifest); err != nil {
			return false, err
		}
	}
	next, err := m.transition(ctx, tx, state, manifest, digest, convert)
	if err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-COMMIT: %w", err)
	}
	return next, nil
}

func readEnforcementState(ctx context.Context, tx *sql.Tx) (enforcementState, error) {
	var row enforcementState
	q, args, err := goqu.Dialect("postgres").From(enforcementMetadata).
		Select("identifier", "enforcement_state", "enforcement_manifest_hash").
		Order(goqu.C("identifier").Asc()).Limit(1).ForUpdate(goqu.Wait).ToSQL()
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&row.id, &row.mode, &row.digest)
	}
	if common.IsPostgresErrorCode(err, "42703") {
		return row, fmt.Errorf("BASYXCFG-ENFORCEMENT-SCHEMASHAPE missing cutover metadata after schema initialization; verify the installed patch, including any unreleased v1.2.4 prototype: %w", err)
	}
	if err != nil {
		return row, fmt.Errorf("BASYXCFG-ENFORCEMENT-STATE: %w", err)
	}
	return row, nil
}

func (m *EnforcementMigration) transition(ctx context.Context, tx *sql.Tx, state enforcementState, manifest []byte, digest string, convert bool) (bool, error) {
	if !m.ctx.Config.PolicyEnforcementEnabled {
		if state.mode != common.EnforcementLegacy {
			return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-ONEWAY database is %s and requires RLS_PV_ENABLED=true", state.mode)
		}
		return false, nil
	}
	if state.digest.Valid && digest != "" && digest != state.digest.String {
		return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-DIGEST the manifest differs from the recorded cutover manifest")
	}
	if state.mode == common.EnforcementMigrated {
		return false, nil
	}
	if digest == "" {
		return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-NOMANIFEST set RLS_PV_MIGRATION_PATH to the scope and login manifest")
	}
	switch state.mode {
	case common.EnforcementLegacy:
		if err := m.preflightManifest(ctx, tx, manifest); err != nil {
			return false, err
		}
		return true, recordEnforcementState(ctx, tx, state.id, common.EnforcementMigrating, digest)
	case common.EnforcementMigrating:
		if !state.digest.Valid {
			return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-NODIGEST migrating database has no recorded manifest")
		}
		if !convert {
			return true, nil
		}
		if err := m.convertAuthorization(ctx, tx, manifest); err != nil {
			return false, err
		}
		return false, recordEnforcementState(ctx, tx, state.id, common.EnforcementMigrated, digest)
	default:
		return false, fmt.Errorf("BASYXCFG-ENFORCEMENT-UNKNOWN invalid durable enforcement state %q", state.mode)
	}
}

func (m *EnforcementMigration) convertAuthorization(ctx context.Context, tx *sql.Tx, manifest []byte) error {
	if err := m.prepareManagers(ctx, tx, manifest, false); err != nil {
		return err
	}
	if err := m.prepareDPPFiles(ctx, tx, manifest, true); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.migrate_relationships", manifest); err != nil {
		return err
	}
	if err := validateStoredShellExtensions(ctx, tx); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.install_value_lookup", nil); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.install_recorder_lookup", manifest); err != nil {
		return err
	}
	if err := installBindingKeys(ctx, tx, manifest, m.bindingKeysPath); err != nil {
		return err
	}
	if err := attestManagedDrafts(ctx, tx, manifest); err != nil {
		return err
	}
	return runEnforcementFunction(ctx, tx, "basyx_enforcement.isolate_policy_scopes", manifest)
}

func attestManagedDrafts(ctx context.Context, tx *sql.Tx, manifest []byte) error {
	var definition struct {
		Scopes []struct {
			Name                 string
			PolicyAdministrators []string
		}
	}
	if err := json.Unmarshal(manifest, &definition); err != nil {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-ATTESTMANIFEST: %w", err)
	}
	for _, scope := range definition.Scopes {
		if len(scope.PolicyAdministrators) == 0 {
			continue
		}
		if err := abacpolicy.AttestHistoricalDraftsTx(ctx, tx, scope.Name); err != nil {
			return fmt.Errorf("BASYXCFG-ENFORCEMENT-ATTESTDRAFTS: %w", err)
		}
	}
	return nil
}

func validateUniqueManifest(ctx context.Context, tx *sql.Tx, manifest []byte) error {
	dataset := goqu.Dialect("postgres").Select(goqu.L("? IS JSON OBJECT WITH UNIQUE KEYS", goqu.Cast(goqu.V(string(manifest)), "text"))).Prepared(true)
	query, args, err := dataset.ToSQL()
	var unique bool
	if err == nil {
		err = tx.QueryRowContext(ctx, query, args...).Scan(&unique)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-JSONCHECK: %w", err)
	}
	if !unique {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-DUPKEY manifest requires unique JSON keys")
	}
	return nil
}

func (m *EnforcementMigration) preflightManifest(ctx context.Context, tx *sql.Tx, manifest []byte) error {
	if _, err := bindingKeys(manifest, m.bindingKeysPath); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.validate_manifest", manifest); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.validate_policy_scopes", manifest); err != nil {
		return err
	}
	if err := installSemanticObjectRoutes(ctx, tx); err != nil {
		return err
	}
	if err := m.prepareManagers(ctx, tx, manifest, true); err != nil {
		return err
	}
	if err := m.prepareDPPFiles(ctx, tx, manifest, false); err != nil {
		return err
	}
	if err := runEnforcementFunction(ctx, tx, "basyx_enforcement.validate_policy_manifest", manifest); err != nil {
		return err
	}
	if err := validateStoredShellExtensions(ctx, tx); err != nil {
		return err
	}
	return runEnforcementFunction(ctx, tx, "basyx_enforcement.fence_legacy_descriptor_jobs", nil)
}

func installSemanticObjectRoutes(ctx context.Context, tx *sql.Tx) error {
	var rows []goqu.Record
	for _, route := range auth.SemanticObjectRoutes() {
		rows = append(rows, goqu.Record{
			"kind": string(route.Kind), "object_scope": route.Scope, "wildcard_pattern": route.WildcardPattern,
			"identifier_pattern": route.IdentifierPattern, "identifier_segment": route.IdentifierSegment, "filter_field": route.FilterField,
		})
	}
	stmt, args, err := goqu.Dialect("postgres").Insert(goqu.S("basyx_enforcement").Table("semantic_object_route")).
		Rows(rows).OnConflict(goqu.DoNothing()).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, stmt, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-OBJECTROUTES: %w", err)
	}
	return nil
}

func runEnforcementFunction(ctx context.Context, tx *sql.Tx, name string, manifest []byte) error {
	fn := goqu.Func(name)
	if manifest != nil {
		fn = goqu.Func(name, goqu.Cast(goqu.V(string(manifest)), "jsonb"))
	}
	q, args, err := goqu.Dialect("postgres").Select(fn).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-CONVERT %s: %w", name, err)
	}
	return nil
}

func recordEnforcementState(ctx context.Context, tx *sql.Tx, id int64, mode, digest string) error {
	q, args, err := goqu.Dialect("postgres").Update(enforcementMetadata).
		Set(goqu.Record{"enforcement_state": mode, "enforcement_manifest_hash": digest}).
		Where(goqu.C("identifier").Eq(id)).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-ENFORCEMENT-RECORD: %w", err)
	}
	return nil
}
