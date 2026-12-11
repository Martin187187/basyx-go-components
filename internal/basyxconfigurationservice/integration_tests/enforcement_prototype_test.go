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

package integration_tests

import (
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/stretchr/testify/require"
)

func TestEnforcementPrototypeCheckPreservesReleasedAndPrototypeState(t *testing.T) {
	cases := []struct {
		name, version, shape string
		rejected             bool
	}{
		{"published_1_2_4", "v1.2.4", "", false},
		{"published_1_2_5", "v1.2.5", "", false},
		{"old_demo", "v1.2.4", "original", true},
		{"scope_rehearsal", "v1.2.4", "rehearsal", true},
		{"interrupted_manual_upgrade", "v1.2.5", "original", true},
		{"unrelated_namespaces", "v1.2.4", "namespaces", false},
		{"current_release", "v1.2.6", "rehearsal", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEmptyScopeFixture(t, false)
			config := &sequences.ExecutionContext{DB: f.db, Context: t.Context()}
			_, err := sequences.NewSystemTable(config).Execute(0)
			require.NoError(t, err)
			seedPrototypeCatalog(t, f, tc.shape)
			q, args, err := goqu.Dialect("postgres").Update("basyxsystem").
				Set(goqu.Record{"schema_version": tc.version, "state": "clean"}).Prepared(true).ToSQL()
			require.NoError(t, err)
			_, err = f.db.ExecContext(t.Context(), q, args...)
			require.NoError(t, err)

			_, err = sequences.NewEnforcementPrototypeCheck(config).Execute(1)
			if tc.rejected {
				require.ErrorContains(t, err, "BASYXCFG-PROTOTYPE-INCOMPATIBLE")
			} else {
				require.NoError(t, err)
			}
			read, args, err := goqu.Dialect("postgres").From("basyxsystem").Select("schema_version", "state").ToSQL()
			require.NoError(t, err)
			var version, state string
			require.NoError(t, f.db.QueryRowContext(t.Context(), read, args...).Scan(&version, &state))
			require.Equal(t, tc.version, version)
			require.Equal(t, "clean", state)
		})
	}
}

func seedPrototypeCatalog(t *testing.T, f *scopeFixture, shape string) {
	t.Helper()
	var ddl string
	switch shape {
	case "rehearsal":
		ddl = "CREATE SCHEMA basyx_enforcement; ALTER TABLE public.basyxsystem ADD COLUMN enforcement_state text"
	case "original":
		ddl = "CREATE SCHEMA basyx_rls; CREATE SCHEMA aas_read; CREATE TABLE basyx_rls.principal(id int); CREATE TABLE basyx_rls.resource(id int)"
	case "namespaces":
		ddl = "CREATE SCHEMA basyx_rls; CREATE SCHEMA aas_read"
	default:
		return
	}
	_, err := f.db.ExecContext(t.Context(), ddl)
	require.NoError(t, err)
}
