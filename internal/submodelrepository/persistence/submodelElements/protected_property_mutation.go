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

package submodelelements

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrProtectedPropertyPostStateDenied identifies a rejected proposal after the addressed Property was authorized.
var ErrProtectedPropertyPostStateDenied = common.NewErrDenied("SMREPO-UPDSME-ABACDENIED Updated submodel element is not accessible under ABAC constraints")

// PropertyMutationRevision records the parent Submodel's revision immediately before and after the mutation.
type PropertyMutationRevision struct {
	Previous int64
	Current  int64
	Accepted bool
}

// PatchProtectedPropertyValue runs the value-only mutation inside the caller's attested transaction.
func PatchProtectedPropertyValue(ctx context.Context, tx *sql.Tx, identifier, path string, raw json.RawMessage) (PropertyMutationRevision, error) {
	if tx == nil {
		return PropertyMutationRevision{}, common.NewInternalServerError("SMREPO-PROTECTEDPATCH-NILTX protected transaction required")
	}
	query, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.patch_property_scalar_value", identifier, path, string(raw))).
		Select("previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return PropertyMutationRevision{}, common.NewInternalServerError("SMREPO-PROTECTEDPATCH-QUERY " + err.Error())
	}
	var revision PropertyMutationRevision
	err = tx.QueryRowContext(ctx, query, args...).Scan(&revision.Previous, &revision.Current, &revision.Accepted)
	if err != nil {
		return PropertyMutationRevision{}, protectedPropertyMutationError(err)
	}
	return revision, nil
}

func protectedPropertyMutationError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return common.NewErrNotFound("SMREPO-PROTECTEDPATCH-NOTFOUND Property not found")
	}
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch databaseError.Message {
		case "ENFORCEMENT-LINKEDPOINT-MISSING", "ENFORCEMENT-LINKEDPOINT-TYPE", "ENFORCEMENT-LINKEDPOINT-INPUT":
			return err
		}
		switch databaseError.Code {
		case "40001", "40P01", "BX001", "BX002":
			return err
		case "42501":
			if databaseError.Message == "ENFORCEMENT-PATCHPROPERTY-POSTSTATE: update denied" {
				return ErrProtectedPropertyPostStateDenied
			}
			return common.NewErrDenied("SMREPO-PROTECTEDPATCH-DENIED Property update denied")
		case "22023", "22P02":
			return common.NewErrBadRequest("SMREPO-PROTECTEDPATCH-VALUE invalid scalar for the stored Property type")
		case "0A000":
			return common.NewErrBadRequest("SMREPO-PROTECTEDPATCH-TYPE unsupported Property type for this profile")
		}
	}
	return common.NewInternalServerError("SMREPO-PROTECTEDPATCH-EXEC " + err.Error())
}
