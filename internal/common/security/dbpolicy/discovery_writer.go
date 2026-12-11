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
	"fmt"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// WriteDiscoveryAssetLinks binds the complete submitted SpecificAssetID list to its owner and service operation.
func (w *Writer) WriteDiscoveryAssetLinks(ctx context.Context, identifier, raw string, appendLinks bool) error {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost || !common.MatchesResourcePath(op.Path, auth.AssetIDLookupPattern+"/", identifier, "") {
		return common.NewErrDenied("DBPOLICY-DISCWRITE-TARGET verified Discovery POST required")
	}
	hash := sha256.Sum256([]byte(raw))
	digest := hex.EncodeToString(hash[:])
	req := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier, MutationHash: digest, DiscoveryAppend: appendLinks}
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindDiscoveryEntry, identifier)
	if conditional.EvaluatesPreconditions(ctx) && (!appendLinks || raw != "[]") {
		locked, err := runDiscoveryAssetWrite(ctx, tx, raw, false)
		if err != nil {
			return err
		}
		if err = conditional.CheckProtectedPostUpsert(ctx, target, locked.existed, locked.previous); err != nil {
			return err
		}
	}
	written, err := runDiscoveryAssetWrite(ctx, tx, raw, true)
	if err != nil {
		return err
	}
	if !written.current.Valid {
		return tx.Commit()
	}
	return conditional.CommitProtectedPut(ctx, tx, target, written.existed, written.previous, written.current.Int64)
}

type discoveryWriteState struct {
	existed  bool
	previous int64
	current  sql.NullInt64
}

func runDiscoveryAssetWrite(ctx context.Context, tx *sql.Tx, payload string, apply bool) (discoveryWriteState, error) {
	var result discoveryWriteState
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.write_discovery_asset_links", payload, apply)).
		Select("existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return result, fmt.Errorf("DBPOLICY-DISCWRITE-QUERY: %w", err)
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(&result.existed, &result.previous, &result.current)
	switch {
	case err == nil:
		return result, nil
	case common.IsPostgresErrorCode(err, "42501"):
		return result, common.NewErrDenied("DBPOLICY-DISCWRITE-DENIED Discovery mutation denied")
	case common.IsPostgresErrorCode(err, "0A000"):
		return result, common.NewErrServiceUnavailable("DBPOLICY-DISCWRITE-POLICY unqualified Discovery mutation rule or representation")
	case common.IsPostgresErrorCode(err, "P0002"):
		return result, common.NewErrNotFound("DBPOLICY-DISCWRITE-DESCRIPTOR Shell Descriptor not found")
	case common.IsPostgresErrorCode(err, "22023"):
		return result, common.NewErrBadRequest("DBPOLICY-DISCWRITE-SHAPE invalid SpecificAssetID list")
	default:
		return result, fmt.Errorf("DBPOLICY-DISCWRITE-EXEC: %w", err)
	}
}
