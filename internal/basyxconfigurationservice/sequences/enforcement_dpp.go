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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
)

// The durable reservation fences edits to the file between the two conversion transactions.
func (m *EnforcementMigration) prepareDPPFiles(ctx context.Context, tx *sql.Tx, manifest []byte, install bool) error {
	var definition struct {
		Scopes []struct {
			Name          string
			DPPPolicyFile string
		}
	}
	if err := json.Unmarshal(manifest, &definition); err != nil {
		return fmt.Errorf("BASYXCFG-DPP-MANIFEST: %w", err)
	}
	configureEvidence := install && m.ctx.Config.History.Evidence.Enabled
	for _, s := range definition.Scopes {
		if s.DPPPolicyFile == "" {
			continue
		}
		if configureEvidence {
			if err := history.ConfigureEvidence(ctx, m.ctx.Config.History.Evidence); err != nil {
				return fmt.Errorf("BASYXCFG-DPP-EVIDENCE: %w", err)
			}
			configureEvidence = false
		}
		router := chi.NewRouter()
		f, err := abacpolicy.ReadDPPFile(s.DPPPolicyFile, router, "")
		if err != nil {
			return err
		}
		repo, err := abacpolicy.NewRepository(m.ctx.DB, s.Name, router, "")
		if err != nil {
			return err
		}
		guarded, err := manifestCompilesScope(ctx, tx, manifest, s.Name)
		if err != nil {
			return err
		}
		if err = repo.PrepareDPPFileTx(ctx, tx, f, s.DPPPolicyFile, install, guarded); err != nil {
			return err
		}
	}
	return nil
}

func manifestCompilesScope(ctx context.Context, tx *sql.Tx, manifest []byte, scope string) (bool, error) {
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.manifest_compiles_scope",
		goqu.Cast(goqu.V(string(manifest)), "jsonb"), scope)).Prepared(true).ToSQL()
	var compiled bool
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&compiled)
	}
	if err != nil {
		return false, fmt.Errorf("BASYXCFG-DPP-COMPILATION: %w", err)
	}
	return compiled, nil
}
