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

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

// HasShellDescriptorPutGrant checks the appropriate scoped relationship for a direct PUT.
func (w *Writer) HasShellDescriptorPutGrant(ctx context.Context) (bool, error) {
	request, ok := shellDescriptorMutationRequest(ctx, http.MethodPut)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_descriptor_put_admission")
}

// PutShellDescriptor creates a Descriptor or changes qualified scalar fields on its locked row.
func (w *Writer) PutShellDescriptor(ctx context.Context, descriptor model.AssetAdministrationShellDescriptor) (model.AssetAdministrationShellDescriptor, bool, error) {
	cfg, configured := common.ConfigFromContext(ctx)
	request, ok := shellDescriptorMutationRequest(ctx, http.MethodPut)
	_, synchronization := auth.ReBACSourceFromContext(ctx)
	if !ok || !configured || synchronization || request.Identifier != descriptor.Id {
		return model.AssetAdministrationShellDescriptor{}, false, common.NewErrDenied("AAS Descriptor access not allowed")
	}
	raw, err := canonicalShellDescriptor(descriptor)
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, false, err
	}
	hash := sha256.Sum256(raw)
	request.MutationHash = hex.EncodeToString(hash[:])
	request.DescriptorCreate = w.shellDescriptorCreateProfile(ctx, cfg)
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	return finishShellDescriptorPut(ctx, tx, string(raw), conditional.Ref(conditional.KindAASDescriptor, descriptor.Id))
}

func checkAndApplyDescriptorPut(ctx context.Context, target conditional.ResourceRef, foundParent bool, run func(bool) (descriptorPutResult, error)) (descriptorPutResult, error) {
	if !conditional.EvaluatesPreconditions(ctx) {
		return run(true)
	}
	before, err := run(false)
	if err != nil {
		return descriptorPutResult{}, err
	}
	if foundParent {
		conditional.SetAddressedExistence(ctx, target, before.existed)
	}
	if err := conditional.CheckProtectedPut(ctx, target, before.existed || foundParent, before.previous); err != nil {
		return descriptorPutResult{}, err
	}
	after, err := run(true)
	if err == nil && (after.existed != before.existed || after.previous != before.previous) {
		return descriptorPutResult{}, fmt.Errorf("DBPOLICY-DESCRIPTORPUT-STATE descriptor changed within its locked transaction")
	}
	return after, err
}
func finishShellDescriptorPut(ctx context.Context, tx *sql.Tx, raw string, target conditional.ResourceRef) (model.AssetAdministrationShellDescriptor, bool, error) {
	result, err := checkAndApplyDescriptorPut(ctx, target, false, func(apply bool) (descriptorPutResult, error) {
		return executeShellDescriptorPut(ctx, tx, raw, apply)
	})
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, false, err
	}
	if !result.current.Valid || (!result.existed && result.current.Int64 <= result.previous) {
		return model.AssetAdministrationShellDescriptor{}, false, fmt.Errorf("DBPOLICY-SHELLDESCPUT-REVISION expected a committed revision")
	}
	var response model.AssetAdministrationShellDescriptor
	if !result.existed {
		response, err = model.DecodeStoredAssetAdministrationShellDescriptor(result.document)
		if err != nil {
			return model.AssetAdministrationShellDescriptor{}, false, fmt.Errorf("DBPOLICY-SHELLDESCPUT-DECODE: %w", err)
		}
		if response.Id != target.Identifier {
			return model.AssetAdministrationShellDescriptor{}, false, fmt.Errorf("DBPOLICY-SHELLDESCPUT-RESULT created descriptor does not match the target")
		}
	}
	err = conditional.CommitProtectedPut(ctx, tx, target, result.existed, result.previous, result.current.Int64)
	return response, !result.existed, err
}

func executeShellDescriptorPut(ctx context.Context, tx *sql.Tx, raw string, apply bool) (descriptorPutResult, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_shell_descriptor", raw, apply)).
		Select("document", "existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return descriptorPutResult{}, fmt.Errorf("DBPOLICY-SHELLDESCPUT-QUERY: %w", err)
	}
	var result descriptorPutResult
	err = tx.QueryRowContext(ctx, query, args...).Scan(&result.document, &result.existed, &result.previous, &result.current)
	if err != nil {
		return descriptorPutResult{}, shellDescriptorPutError(err)
	}
	return result, nil
}

type shellDescriptorPutCreationDenied struct{ error }

func (err shellDescriptorPutCreationDenied) Unwrap() error { return err.error }

// IsShellDescriptorPutCreationDenied reports which legacy denial response the current PUT uses.
func IsShellDescriptorPutCreationDenied(err error) bool {
	var creationDenied shellDescriptorPutCreationDenied
	return errors.As(err, &creationDenied)
}

func shellDescriptorPutError(err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) {
		switch postgres.Code {
		case "42501":
			denied := common.NewErrDenied("AAS Descriptor access not allowed")
			if postgres.Message == "ENFORCEMENT-SHELLDESCPUT-CREATE-DENIED" {
				return shellDescriptorPutCreationDenied{denied}
			}
			return denied
		case "22023":
			return common.NewErrBadRequest(postgres.Message)
		case "0A000":
			return common.NewErrServiceUnavailable("AASREG-PUTAASDESC-PROFILE unqualified Shell Descriptor PUT graph or policy")
		}
	}
	return fmt.Errorf("DBPOLICY-SHELLDESCPUT-EXEC: %w", err)
}
