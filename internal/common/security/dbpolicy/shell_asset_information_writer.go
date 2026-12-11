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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const shellAssetInformationSuffix = "/asset-information"

// HasShellAssetInformationUpdateGrant checks the scoped UPDATE relationship on the addressed Shell.
func (w *Writer) HasShellAssetInformationUpdateGrant(ctx context.Context) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPut {
		return false, nil
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(op.Path, ShellCollection+"/"), shellAssetInformationSuffix)
	identifier, err := common.DecodeAPIIdentifier(encoded)
	if err != nil || !common.MatchesResourcePath(op.Path, ShellCollection+"/", identifier, shellAssetInformationSuffix) {
		return false, nil
	}
	req := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.shell_asset_information_update_admission")
}

// PutShellAssetInformation replaces asset metadata on the locked Shell and commits its revision.
func (w *Writer) PutShellAssetInformation(ctx context.Context, identifier, raw string) error {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPut || !common.MatchesResourcePath(op.Path, ShellCollection+"/", identifier, shellAssetInformationSuffix) {
		return fmt.Errorf("DBPOLICY-PUTASSETINFO-TARGET verified Shell asset information target required")
	}
	hash := sha256.Sum256([]byte(raw))
	req := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier, MutationHash: hex.EncodeToString(hash[:])}
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	previous, current, err := runShellAssetInformationPut(ctx, tx, raw)
	if err != nil {
		return shellAssetInformationPutError(err, identifier)
	}
	return conditional.CommitProtectedPut(ctx, tx, conditional.Ref(conditional.KindAAS, identifier), true, previous, current)
}

func runShellAssetInformationPut(ctx context.Context, tx *sql.Tx, raw string) (int64, int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_shell_asset_information", raw)).
		Select("previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return 0, 0, fmt.Errorf("DBPOLICY-PUTASSETINFO-QUERY: %w", err)
	}
	var previous, current int64
	err = tx.QueryRowContext(ctx, query, args...).Scan(&previous, &current)
	return previous, current, err
}

func shellAssetInformationPutError(err error, identifier string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-PUTASSETINFO-MISSINGASSET":
			return common.NewErrNotFound("AASREPO-PUTASSETINFO-ASSETINFONOTFOUND Asset Information for Asset Administration Shell with ID '" + identifier + "' not found")
		case pg.Code == "P0002":
			return common.NewErrNotFound("AASREPO-PUTASSETINFO-AASNOTFOUND Asset Administration Shell with ID '" + identifier + "' not found")
		case pg.Code == "42501" && pg.Message == "ENFORCEMENT-PUTASSETINFO-PROPOSED":
			return common.NewErrDenied("AASREPO-PUTASSETINFO-ABACDENIED updated AAS is not accessible under ABAC constraints")
		case pg.Code == "42501":
			return common.NewErrDenied("AASREPO-PUTASSETINFO-ABACDENIED updating this AAS is not allowed")
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-PUTASSETINFO-THUMBNAILPATH":
			return common.NewErrBadRequest("AASREPO-PUTASSETINFORMATION-THUMBNAILPATH managed thumbnail path must match the shell's current thumbnail")
		case pg.Code == "22023":
			return common.NewErrBadRequest("AASREPO-PUTASSETINFO-SHAPE invalid Asset Information")
		case pg.Code == "0A000":
			return common.NewErrServiceUnavailable("AASREPO-PUTASSETINFO-PROFILE unqualified Shell asset information update")
		}
	}
	return fmt.Errorf("DBPOLICY-PUTASSETINFO-EXEC: %w", err)
}
