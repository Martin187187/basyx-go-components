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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
)

func (m *EnforcementMigration) prepareManagers(ctx context.Context, tx *sql.Tx, manifest []byte, initial bool) error {
	var mapping struct {
		Scopes []struct {
			Name           string
			Managers       []string
			Administrators *[]string `json:"rebacAdministrators"`
		}
	}
	if err := json.Unmarshal(manifest, &mapping); err != nil {
		return fmt.Errorf("BASYXCFG-MANAGER-MANIFEST: %w", err)
	}
	for _, scope := range mapping.Scopes {
		if len(scope.Managers) == 0 {
			if scope.Administrators != nil {
				return fmt.Errorf("BASYXCFG-MANAGER-UNUSED administrators require a scoped management login")
			}
			continue
		}
		entries := m.ctx.Config.ReBAC.Administrators
		if scope.Administrators != nil {
			entries = *scope.Administrators
		}
		keys, err := rebac.AdministratorKeys(entries)
		if err != nil {
			return err
		}
		if err := pinManagerKeys(ctx, tx, scope.Name, keys, initial); err != nil {
			return err
		}
	}
	return nil
}

func pinManagerKeys(ctx context.Context, tx *sql.Tx, scope string, keys []string, initial bool) error {
	raw, err := json.Marshal(keys)
	if err != nil {
		return fmt.Errorf("BASYXCFG-MANAGER-KEYS: %w", err)
	}
	table := goqu.S("basyx_enforcement").Table("manager_admins")
	d := goqu.Dialect("postgres")
	if initial {
		q, args, buildErr := d.Insert(table).Rows(goqu.Record{"scope_name": scope, "subject_keys": string(raw)}).Prepared(true).ToSQL()
		if buildErr != nil {
			return fmt.Errorf("BASYXCFG-MANAGER-PIN: %w", buildErr)
		}
		if _, err = tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("BASYXCFG-MANAGER-PIN: %w", err)
		}
		return nil
	}
	q, args, err := d.From(table).Select(goqu.C("subject_keys").Eq(goqu.Cast(goqu.V(string(raw)), "jsonb"))).Where(goqu.C("scope_name").Eq(scope)).Prepared(true).ToSQL()
	var same bool
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&same)
	}
	if err != nil || !same {
		return fmt.Errorf("BASYXCFG-MANAGER-CHANGED scoped administrators must match cutover preflight")
	}
	return nil
}

// PublishReBACAdministrators rotates a single scope's configured administrator set using an operator credential.
func PublishReBACAdministrators(ctx context.Context, cfg *common.Config, expectedPath string) error {
	if !cfg.PolicyEnforcementEnabled {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-FLAG migrated enforcement mode is required")
	}
	scope, err := common.ConfiguredPolicyScope(cfg, "submodelrepositoryservice")
	if err != nil {
		return err
	}
	// #nosec G304 G703 -- operator-supplied path containing the expected prior configuration.
	raw, err := os.ReadFile(expectedPath)
	if err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EXPECTED cannot read expected administrator array")
	}
	var expected []string
	if err = json.Unmarshal(raw, &expected); err != nil || expected == nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EXPECTED expected a JSON string array")
	}
	db, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, "submodelrepositoryservice", common.CURRENT_DATABASE_VERSION)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err = history.ConfigureEvidence(ctx, cfg.History.Evidence); err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EVIDENCE: %w", err)
	}
	return publishAdministratorChange(ctx, db, scope, expected, cfg.ReBAC.Administrators)
}

func publishAdministratorChange(ctx context.Context, db *sql.DB, scope string, previous, current []string) error {
	expected, err := rebac.AdministratorKeys(previous)
	if err != nil {
		return err
	}
	next, err := rebac.AdministratorKeys(current)
	if err != nil {
		return err
	}
	a, err := json.Marshal(expected)
	if err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EXPECTED: %w", err)
	}
	b, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-NEXT: %w", err)
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.publish_manager_admins", scope,
		goqu.Cast(goqu.V(string(a)), "jsonb"), goqu.Cast(goqu.V(string(b)), "jsonb"))).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-QUERY: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-BEGIN: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var raw []byte
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&raw); err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EXECUTE: %w", err)
	}
	if len(raw) > 0 {
		var event rebac.AuditEvent
		if err = json.Unmarshal(raw, &event); err != nil {
			return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-EVENT: %w", err)
		}
		if err = rebac.CompleteScopedAudit(ctx, tx, event); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("BASYXCFG-ADMINPUBLISHER-COMMIT: %w", err)
	}
	return nil
}
