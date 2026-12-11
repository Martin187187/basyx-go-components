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

package dbpolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
)

// Manager binds bounded Submodel grant operations to verified principals.
type Manager struct {
	*payloadLogin
	admins []string
}

// OpenManager checks the scope's configured admin identities and both dedicated credentials.
func OpenManager(ctx context.Context, cfg *common.Config, service string, control *sql.DB) (*Manager, error) {
	if !cfg.ReBAC.Enabled {
		return nil, nil
	}
	login, err := openLogin(ctx, cfg, service, "RLS_PV_MANAGER_DSN", "RLS_PV_MANAGER_BINDING_KEY_FILE", common.OpenRelationshipManagerPool)
	if err != nil || login == nil {
		return nil, err
	}
	keys, err := rebac.AdministratorKeys(cfg.ReBAC.Administrators)
	if err == nil {
		err = verifyManagementScope(ctx, login, control, keys)
	}
	if err != nil {
		_ = login.Close()
		return nil, err
	}
	return &Manager{payloadLogin: login, admins: keys}, nil
}

func verifyManagementScope(ctx context.Context, login *payloadLogin, control *sql.DB, keys []string) error {
	raw, err := json.Marshal(keys)
	if err != nil {
		return fmt.Errorf("DBPOLICY-MANAGER-KEYS: %w", err)
	}
	d := goqu.Dialect("postgres")
	for _, check := range []struct {
		db    *sql.DB
		query *goqu.SelectDataset
	}{
		{control, d.Select(goqu.Func("basyx_enforcement.controller_safe", login.scope))},
		{login.db, d.Select(goqu.Func("basyx_enforcement.manager_admin_match", goqu.Cast(goqu.V(string(raw)), "jsonb")))},
	} {
		q, args, err := check.query.Prepared(true).ToSQL()
		var valid bool
		if err == nil {
			err = check.db.QueryRowContext(ctx, q, args...).Scan(&valid)
		}
		if err != nil {
			return fmt.Errorf("DBPOLICY-MANAGER-SCOPE: %w", err)
		}
		if !valid {
			return fmt.Errorf("DBPOLICY-MANAGER-MISMATCH restricted control credentials and the pinned scoped administrator set are required")
		}
	}
	return nil
}

// BeginManagement signs the current verified route, audience-specific subject keys, submitted grants and precondition.
func (m *Manager) BeginManagement(ctx context.Context, id string, intent rebac.ManagementIntent) (*sql.Tx, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !auth.IsAuthenticated(ctx) {
		return nil, fmt.Errorf("DBPOLICY-MANAGER-IDENTITY verified management route and identity required")
	}
	intent.AdminKeys = m.admins
	return m.beginOperation(ctx, requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, Management: &intent}, nil)
}
