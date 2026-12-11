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

// Package rlspv implements the fixed-policy reader used by the BaSyxRLSPVExample.
package rlspv

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/doug-martin/goqu/v9"
	_ "github.com/doug-martin/goqu/v9/dialect/postgres"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

var dialect = goqu.Dialect("postgres")

// ErrUnauthorized means the request has no verified OIDC identity.
var ErrUnauthorized = errors.New("RLS-PV-READ-UNAUTHENTICATED")

// ErrNotFound covers both absent and inaccessible resources.
var ErrNotFound = errors.New("RLS-PV-READ-NOTFOUND")

// ErrTooLarge prevents returning a silently truncated hierarchy.
var ErrTooLarge = errors.New("RLS-PV-READ-TOOLARGE")

// Store uses separate restricted reader and identity-broker connections.
type Store struct {
	reader *sql.DB
	broker *sql.DB
}

// NewStore rejects privileged or incorrectly provisioned runtime connections.
func NewStore(ctx context.Context, reader, broker *sql.DB) (*Store, error) {
	if reader == nil || broker == nil || reader == broker {
		return nil, errors.New("RLS-PV-INIT-POOLS separate reader and broker pools are required")
	}
	for _, entry := range []struct {
		db      *sql.DB
		purpose string
	}{{reader, "reader"}, {broker, "broker"}} {
		query, args, err := dialect.Select(goqu.Func("basyx_rls.runtime_safe", entry.purpose)).Prepared(true).ToSQL()
		if err != nil {
			return nil, fmt.Errorf("RLS-PV-INIT-QUERY: %w", err)
		}
		var safe bool
		if err = entry.db.QueryRowContext(ctx, query, args...).Scan(&safe); err != nil {
			return nil, fmt.Errorf("RLS-PV-INIT-CHECK: %w", err)
		}
		if !safe {
			return nil, fmt.Errorf("RLS-PV-INIT-PRIVILEGES unsafe %s login", entry.purpose)
		}
	}
	return &Store{reader: reader, broker: broker}, nil
}

type binding struct {
	pid int
	xid string
}

func (s *Store) read(ctx context.Context, operation func(context.Context, *sql.Tx) error) error {
	claims := auth.ClaimsFromContext(ctx)
	issuer, issuerOK := claims.GetString("iss")
	subject, subjectOK := claims.GetString("sub")
	if !auth.IsAuthenticated(ctx) || !issuerOK || !subjectOK || issuer == "" || subject == "" {
		return ErrUnauthorized
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.reader.BeginTx(readCtx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("RLS-PV-READ-BEGIN: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	bound, err := s.bind(readCtx, tx, issuer, subject)
	if err != nil {
		return err
	}
	defer s.unbind(ctx, bound)
	if err = operation(readCtx, tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("RLS-PV-READ-COMMIT: %w", err)
	}
	return nil
}

func (s *Store) bind(ctx context.Context, tx *sql.Tx, issuer, subject string) (binding, error) {
	var bound binding
	query, args, err := dialect.Select(
		goqu.Func("pg_backend_pid"),
		goqu.Cast(goqu.Func("pg_current_xact_id"), "TEXT"),
		goqu.Func("set_config", "statement_timeout", "4000", true),
		goqu.Func("set_config", "search_path", "pg_catalog", true),
	).Prepared(true).ToSQL()
	if err != nil {
		return bound, fmt.Errorf("RLS-PV-BIND-QUERY: %w", err)
	}
	var timeout, searchPath string
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&bound.pid, &bound.xid, &timeout, &searchPath); err != nil {
		return bound, fmt.Errorf("RLS-PV-BIND-IDENTIFY: %w", err)
	}
	query, args, err = dialect.Select(
		goqu.Func("basyx_rls.bind_request", bound.pid, bound.xid, issuer, subject),
	).Prepared(true).ToSQL()
	if err != nil {
		return bound, fmt.Errorf("RLS-PV-BIND-PREPARE: %w", err)
	}
	var accepted bool
	if err = s.broker.QueryRowContext(ctx, query, args...).Scan(&accepted); err != nil {
		return bound, fmt.Errorf("RLS-PV-BIND-EXECUTE: %w", err)
	}
	if !accepted {
		return bound, errors.New("RLS-PV-BIND-REJECTED transaction already bound")
	}
	return bound, nil
}

func (s *Store) unbind(ctx context.Context, bound binding) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	query, args, err := dialect.Select(
		goqu.Func("basyx_rls.unbind_request", bound.pid, bound.xid),
	).Prepared(true).ToSQL()
	if err == nil {
		_, err = s.broker.ExecContext(cleanupCtx, query, args...)
	}
	if err != nil {
		slog.ErrorContext(ctx, "request binding cleanup failed", "error.code", "RLS-PV-UNBIND-EXECUTE", "error", err)
	}
}
