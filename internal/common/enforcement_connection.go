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

package common

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/doug-martin/goqu/v9/exp"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type enforcementBinding struct {
	enabled     bool
	scope       string
	payloadRole telemetry.DatabasePoolRole
	recorder    bool
	capability  string
	database    *enforcementDatabaseBinding
}

// Durable database enforcement modes used by configuration and application services.
const (
	EnforcementLegacy    = "legacy"
	EnforcementMigrating = "migrating"
	EnforcementMigrated  = "migrated"
)

// StrictRelationshipControl identifies the controller capability assigned to this login during conversion.
func StrictRelationshipControl(ctx context.Context, cfg *Config, db *sql.DB) (bool, error) {
	if cfg == nil || !cfg.PolicyEnforcementEnabled {
		return false, nil
	}
	q, args, err := goqu.Dialect("postgres").Select(controllerPrivilege()).ToSQL()
	var strict bool
	if err == nil {
		err = db.QueryRowContext(ctx, q, args...).Scan(&strict)
	}
	if err != nil {
		return false, fmt.Errorf("DB-ENFORCEMENT-CONTROLLER: %w", err)
	}
	return strict, nil
}

// RequirePolicyFollower verifies that this scope's controller can read policy without changing it.
func RequirePolicyFollower(ctx context.Context, db *sql.DB, scope string) error {
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.policy_follower_safe", scope)).Prepared(true).ToSQL()
	var safe bool
	if err == nil {
		err = db.QueryRowContext(ctx, q, args...).Scan(&safe)
	}
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-FOLLOWER: %w", err)
	}
	if !safe {
		return fmt.Errorf("DB-ENFORCEMENT-FOLLOWER a read-only scoped controller is required")
	}
	return nil
}

func controllerPrivilege() exp.SQLFunctionExpression {
	return goqu.Func("has_function_privilege", "basyx_enforcement.controller_safe(text)", "EXECUTE")
}

func authorizedPoolOpener(cfg *Config, service string) (postgresPoolOpener, error) {
	if cfg == nil {
		return nil, fmt.Errorf("DB-ENFORCEMENT-CONFIG missing service configuration")
	}
	scope, err := ConfiguredPolicyScope(cfg, service)
	if err != nil {
		return nil, err
	}
	binding := enforcementBinding{enabled: cfg.PolicyEnforcementEnabled, scope: scope}
	return func(ctx context.Context, pg PostgresConfig, name string, role telemetry.DatabasePoolRole) (*sql.DB, error) {
		return openServicePool(ctx, pg, name, role, &binding)
	}, nil
}

func openEnforcementConnection(ctx context.Context, dsn string, binding *enforcementBinding) (*sql.DB, error) {
	if binding == nil {
		return sql.Open("pgx", dsn)
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("DB-ENFORCEMENT-DSN invalid PostgreSQL connection settings")
	}
	configured := *binding
	configured.database = enforcementDatabaseFromContext(ctx)
	return stdlib.OpenDB(*config, stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
		if err := configured.afterConnect(ctx, conn); err != nil {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			_ = conn.Close(closeCtx)
			return err
		}
		return nil
	})), nil
}

func checkEnforcementState(state string, enabled bool) error {
	switch state {
	case EnforcementMigrating:
		return fmt.Errorf("DB-ENFORCEMENT-MIGRATING resume the configuration service migration")
	case EnforcementLegacy:
		if enabled {
			return fmt.Errorf("DB-ENFORCEMENT-PENDING run the configuration service with RLS_PV_ENABLED=true")
		}
	case EnforcementMigrated:
		if !enabled {
			return fmt.Errorf("DB-ENFORCEMENT-REQUIRED this database requires RLS_PV_ENABLED=true")
		}
	default:
		return fmt.Errorf("DB-ENFORCEMENT-STATE unknown database enforcement state %q", state)
	}
	return nil
}

// Every physical connection, including a replacement or replica connection,
// must resolve the configured scope using its authenticated database login.
func (b enforcementBinding) afterConnect(ctx context.Context, conn *pgx.Conn) error {
	builder := goqu.Dialect("postgres")
	query, args, err := builder.From(goqu.S("public").Table("basyxsystem")).
		Select(goqu.C("enforcement_state")).Order(goqu.C("identifier").Asc()).Limit(1).ToSQL()
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-STATEQUERY: %w", err)
	}
	var state string
	if err = conn.QueryRow(ctx, query, args...).Scan(&state); err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-METADATA run the configuration service to initialize this database: %w", err)
	}
	if err = checkEnforcementState(state, b.enabled); err != nil || !b.enabled {
		return err
	}
	if b.payloadRole != "" || b.capability != "" {
		if err := b.verifyPayloadRole(ctx, conn); err != nil {
			return err
		}
	}
	return b.bindScope(ctx, conn)
}

func (b enforcementBinding) bindScope(ctx context.Context, conn *pgx.Conn) error {
	builder := goqu.Dialect("postgres")
	query, args, err := builder.Select(goqu.Func("basyx_enforcement.scope_schema", b.scope), controllerPrivilege()).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-SCOPEQUERY: %w", err)
	}
	var schema sql.NullString
	var strict bool
	if err = conn.QueryRow(ctx, query, args...).Scan(&schema, &strict); err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-LOOKUP: %w", err)
	}
	if strict {
		b.capability = "basyx_enforcement.controller_safe"
		if err = b.verifyPayloadRole(ctx, conn); err != nil {
			return err
		}
	}
	if !schema.Valid || schema.String == "" {
		return fmt.Errorf("DB-ENFORCEMENT-SCOPE login is not bound to scope %q", b.scope)
	}
	if b.database != nil && (strict || b.payloadRole != "" || b.capability == companyLookupCapability) {
		if err = b.database.verify(ctx, conn, b.scope, b.payloadRole, b.recorder); err != nil {
			return err
		}
	}
	path := "pg_catalog, " + pgx.Identifier{schema.String}.Sanitize() + ", public, pg_temp"
	query, args, err = builder.Select(goqu.Func("pg_catalog.set_config", "search_path", path, false)).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-SEARCHPATHQUERY: %w", err)
	}
	if _, err = conn.Exec(ctx, query, args...); err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-SEARCHPATH: %w", err)
	}
	return nil
}

const companyLookupCapability = "basyx_enforcement.company_lookup_safe"

// OpenCompanyLookupPools validates the dedicated public Company capability on every connection.
func OpenCompanyLookupPools(ctx context.Context, cfg *Config) (*PostgresPools, error) {
	const service = "companylookupservice"
	if !cfg.PolicyEnforcementEnabled {
		return OpenPostgresPoolsWithSchemaValidation(ctx, cfg, service, CURRENT_DATABASE_VERSION)
	}
	scope, err := ConfiguredPolicyScope(cfg, service)
	if err != nil {
		return nil, err
	}
	ctx = WithEnforcementDatabaseBinding(ctx)
	opener := func(ctx context.Context, pg PostgresConfig, service string, role telemetry.DatabasePoolRole) (*sql.DB, error) {
		binding := enforcementBinding{enabled: true, scope: scope, capability: companyLookupCapability}
		if role == telemetry.DatabasePoolRoleReader {
			binding.payloadRole = role
		}
		return openServicePool(ctx, pg, service, role, &binding)
	}
	writer, err := openValidatedWriter(ctx, cfg.Postgres, service, CURRENT_DATABASE_VERSION, opener)
	if err != nil {
		return nil, err
	}
	return attachPostgresReader(ctx, cfg.Postgres, service, writer, opener)
}

// OpenProtectedReadPool checks the dedicated payload reader on every connection.
func OpenProtectedReadPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-protected-reader", telemetry.DatabasePoolRoleReader, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleReader, scope: scope})
}

// OpenProtectedWritePool checks the dedicated payload writer on every connection.
func OpenProtectedWritePool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-protected-writer", telemetry.DatabasePoolRoleWriter, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleWriter, scope: scope})
}

// OpenRecorderPool verifies that only the scoped recorder holds this primary connection.
func OpenRecorderPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-recorder", telemetry.DatabasePoolRoleWriter, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleWriter, scope: scope, recorder: true})
}

// OpenRecorderInspectorPool verifies the operator login for scoped receipt inspection.
func OpenRecorderInspectorPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-recorder-inspector", telemetry.DatabasePoolRoleReader, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleReader, scope: scope, capability: "basyx_enforcement.recorder_inspector_safe"})
}

// OpenRelationshipManagerPool verifies the dedicated login on each primary connection.
func OpenRelationshipManagerPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-relationship-manager", telemetry.DatabasePoolRoleWriter, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleWriter, scope: scope, capability: "basyx_enforcement.manager_safe"})
}

// OpenDPPReadPool verifies the fixed DPP product lookup role on every connection.
func OpenDPPReadPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-dpp-reader", telemetry.DatabasePoolRoleReader, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleReader, scope: scope, capability: "basyx_enforcement.dpp_reader_safe"})
}

// OpenDPPWritePool verifies the fixed DPP metadata mutation role on every connection.
func OpenDPPWritePool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-dpp-writer", telemetry.DatabasePoolRoleWriter, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleWriter, scope: scope, capability: "basyx_enforcement.dpp_writer_safe"})
}

// OpenPolicyAdminPool validates the scoped action-only policy administration credential on every connection.
func OpenPolicyAdminPool(ctx context.Context, pg PostgresConfig, dsn, service, scope string) (*sql.DB, error) {
	pg.DSN = dsn
	return openServicePool(ctx, pg, service+"-policy-admin", telemetry.DatabasePoolRoleWriter, &enforcementBinding{enabled: true, payloadRole: telemetry.DatabasePoolRoleWriter, scope: scope, capability: "basyx_enforcement.policy_admin_safe"})
}

func (b enforcementBinding) verifyPayloadRole(ctx context.Context, conn *pgx.Conn) error {
	check := "basyx_enforcement.protected_reader_safe"
	switch {
	case b.capability != "":
		check = b.capability
	case b.recorder:
		check = "basyx_enforcement.recorder_safe"
	case b.payloadRole == telemetry.DatabasePoolRoleWriter:
		check = "basyx_enforcement.protected_writer_safe"
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func(check, b.scope)).Prepared(true).ToSQL()
	var safe bool
	if err == nil {
		err = conn.QueryRow(ctx, q, args...).Scan(&safe)
	}
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-PAYLOADACL: %w", err)
	}
	if !safe {
		return fmt.Errorf("DB-ENFORCEMENT-PAYLOADROLE protected payload login has incompatible privileges")
	}
	return nil
}
