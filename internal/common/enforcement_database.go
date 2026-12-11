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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/telemetry"
	"github.com/jackc/pgx/v5"
)

type enforcementDatabaseKey struct{}

type enforcementDatabaseIdentity struct {
	system   string
	database string
	oid      string
}

type enforcementDatabaseBinding struct {
	primary       atomic.Pointer[enforcementDatabaseIdentity]
	recorderOwner bool
}

// WithEnforcementDatabaseBinding connects a service's controller and payload pool setup.
// Open the controller first. Each physical connection checks the pinned database.
func WithEnforcementDatabaseBinding(ctx context.Context) context.Context {
	return context.WithValue(ctx, enforcementDatabaseKey{}, &enforcementDatabaseBinding{})
}

// WithRecorderDatabaseBinding pins the trusted recorder's dedicated primary across replacement connections.
func WithRecorderDatabaseBinding(ctx context.Context) context.Context {
	return context.WithValue(ctx, enforcementDatabaseKey{}, &enforcementDatabaseBinding{recorderOwner: true})
}

// EnforcementDatabaseFingerprint returns the identity already pinned at pool startup.
func EnforcementDatabaseFingerprint(ctx context.Context) (string, error) {
	binding := enforcementDatabaseFromContext(ctx)
	if binding == nil {
		return "", errors.New("DB-ENFORCEMENT-IDENTITY-UNBOUND pinned database identity required")
	}
	db := binding.primary.Load()
	if db == nil {
		return "", errors.New("DB-ENFORCEMENT-IDENTITY-UNBOUND pinned database identity required")
	}
	digest := sha256.Sum256([]byte("basyx-postgres-database-v1\x00" + db.system + "\x00" + db.database + "\x00" + db.oid))
	return hex.EncodeToString(digest[:]), nil
}

func enforcementDatabaseFromContext(ctx context.Context) *enforcementDatabaseBinding {
	binding, _ := ctx.Value(enforcementDatabaseKey{}).(*enforcementDatabaseBinding)
	return binding
}

func (b *enforcementDatabaseBinding) verify(ctx context.Context, conn *pgx.Conn, scope string, role telemetry.DatabasePoolRole, recorder bool) error {
	var actual enforcementDatabaseIdentity
	var standby bool
	q, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.database_identity", scope)).
		Select("system_id", "database_name", "database_oid", "standby").Prepared(true).ToSQL()
	if err == nil {
		err = conn.QueryRow(ctx, q, args...).Scan(&actual.system, &actual.database, &actual.oid, &standby)
	}
	if err != nil {
		return fmt.Errorf("DB-ENFORCEMENT-IDENTITY-READ: %w", err)
	}
	if standby && role != telemetry.DatabasePoolRoleReader {
		return errors.New("DB-ENFORCEMENT-IDENTITY-PRIMARY a controller or writer requires a PostgreSQL primary")
	}
	if b.authoritative(role, recorder) {
		b.primary.CompareAndSwap(nil, &actual)
	}
	expected := b.primary.Load()
	if expected == nil {
		return errors.New("DB-ENFORCEMENT-IDENTITY-CONTROLLER open the authoritative controller first")
	}
	if *expected != actual {
		return errors.New("DB-ENFORCEMENT-IDENTITY-MISMATCH configured pool does not belong to the controller database")
	}
	return nil
}

func (b *enforcementDatabaseBinding) authoritative(role telemetry.DatabasePoolRole, recorder bool) bool {
	if b.recorderOwner {
		return recorder
	}
	return role == ""
}
