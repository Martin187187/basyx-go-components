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
	"fmt"

	"github.com/doug-martin/goqu/v9"
)

// EnforcementPrototypeCheck identifies unreleased layouts that share published version numbers.
type EnforcementPrototypeCheck struct{ ctx *ExecutionContext }

// NewEnforcementPrototypeCheck runs after v1.2.3 and before either of the published temporal migrations.
func NewEnforcementPrototypeCheck(ctx *ExecutionContext) *EnforcementPrototypeCheck {
	return &EnforcementPrototypeCheck{ctx: ctx}
}

// GetDescription describes the read-only compatibility check.
func (*EnforcementPrototypeCheck) GetDescription(step int) string {
	return fmt.Sprintf("[Step %d] Checking for an unreleased enforcement schema", step)
}

// Execute reads the version and the two incompatible prototype signatures under the schema session lock.
func (c *EnforcementPrototypeCheck) Execute(_ int) (int, error) {
	if c.ctx == nil || c.ctx.DB == nil {
		return 1, fmt.Errorf("BASYXCFG-PROTOTYPE-NODB: database connection is not initialized")
	}
	session, unlock, err := lockSchema(c.ctx.Context, c.ctx.DB)
	if err != nil {
		return 1, fmt.Errorf("BASYXCFG-PROTOTYPE-LOCK: %w", err)
	}
	defer unlock()

	pg := goqu.Dialect("postgres")
	system := goqu.S("public").Table("basyxsystem")
	ambiguous := pg.From(system).Select("schema_version").Order(goqu.C("identifier").Asc()).Limit(1)
	hasMarker := pg.From(goqu.S("pg_catalog").Table("pg_attribute").As("marker")).Select(goqu.I("marker.attnum")).Where(
		goqu.I("marker.attrelid").Eq(goqu.Func("pg_catalog.to_regclass", "public.basyxsystem")),
		goqu.I("marker.attname").Eq("enforcement_state"), goqu.I("marker.attnum").Gt(0), goqu.I("marker.attisdropped").IsFalse(),
	)
	prototypeRelations := pg.From(goqu.S("pg_catalog").Table("pg_class").As("r")).
		Join(goqu.S("pg_catalog").Table("pg_namespace").As("n"), goqu.On(goqu.I("n.oid").Eq(goqu.I("r.relnamespace")))).
		Select(goqu.I("n.oid")).Where(goqu.I("n.nspname").Eq("basyx_rls"), goqu.I("r.relname").In("principal", "resource")).
		GroupBy(goqu.I("n.oid")).Having(goqu.COUNT(goqu.I("r.oid")).Eq(2))
	signatures := goqu.Or(
		goqu.And(goqu.Exists(hasMarker), goqu.Func("pg_catalog.to_regnamespace", "basyx_enforcement").IsNotNull()),
		goqu.And(goqu.Exists(prototypeRelations), goqu.Func("pg_catalog.to_regnamespace", "aas_read").IsNotNull()),
	)
	query, args, err := pg.Select(goqu.Exists(pg.From(ambiguous.As("recorded")).Select(goqu.C("schema_version")).
		Where(goqu.C("schema_version").In("v1.2.4", "v1.2.5"), signatures))).Prepared(true).ToSQL()
	if err != nil {
		return 1, fmt.Errorf("BASYXCFG-PROTOTYPE-QUERY: %w", err)
	}
	var incompatible bool
	if err := session.QueryRowContext(c.ctx.Context, query, args...).Scan(&incompatible); err != nil {
		return 1, fmt.Errorf("BASYXCFG-PROTOTYPE-READ: %w", err)
	}
	if incompatible {
		return 1, fmt.Errorf("BASYXCFG-PROTOTYPE-INCOMPATIBLE: unreleased enforcement database detected; keep its volume and use a fresh database for this local version")
	}
	return 0, nil
}
