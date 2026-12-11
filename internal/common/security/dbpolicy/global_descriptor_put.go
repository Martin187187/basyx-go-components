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
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// PutGlobalSubmodelDescriptor replaces or creates the independently registered descriptor.
func (w *Writer) PutGlobalSubmodelDescriptor(ctx context.Context, descriptor model.SubmodelDescriptor) (model.SubmodelDescriptor, bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPut || !common.MatchesResourcePath(op.Path, SubmodelDescriptorCollection+"/", descriptor.Id, "") {
		return model.SubmodelDescriptor{}, false, common.NewErrDenied("Submodel Descriptor access not allowed")
	}
	if _, derived := auth.ReBACSourceFromContext(ctx); w.rebacEnabled && derived {
		return model.SubmodelDescriptor{}, false, common.NewErrServiceUnavailable("DBPOLICY-SMDESCPUT-DERIVATION direct replacement requires an independent descriptor")
	}
	raw, err := canonicalSubmodelDescriptor(descriptor)
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	hash := sha256.Sum256(raw)
	request := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: descriptor.Id, MutationHash: hex.EncodeToString(hash[:])}
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	return finishGlobalDescriptorPut(ctx, tx, conditional.Ref(conditional.KindSubmodelDescriptor, descriptor.Id), string(raw))
}

func globalDescriptorPutError(err error) error {
	switch {
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("Submodel Descriptor access not allowed")
	case common.IsPostgresErrorCode(err, "22023"):
		return embeddedDescriptorCreateError(err)
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("DBPOLICY-SMDESCPUT-PROFILE unqualified global descriptor write policy")
	default:
		return fmt.Errorf("DBPOLICY-SMDESCPUT-EXEC: %w", err)
	}
}

func finishGlobalDescriptorPut(ctx context.Context, tx *sql.Tx, target conditional.ResourceRef, raw string) (model.SubmodelDescriptor, bool, error) {
	result, err := checkAndApplyDescriptorPut(ctx, target, false, func(apply bool) (descriptorPutResult, error) {
		return runGlobalDescriptorPut(ctx, tx, raw, apply)
	})
	if err != nil {
		return model.SubmodelDescriptor{}, false, err
	}
	if !result.current.Valid || (!result.existed && result.current.Int64 <= result.previous) {
		return model.SubmodelDescriptor{}, false, fmt.Errorf("DBPOLICY-SMDESCPUT-REVISION expected committed descriptor revision")
	}
	var response model.SubmodelDescriptor
	if !result.existed {
		response, err = model.DecodeStoredSubmodelDescriptor(result.document)
		if err != nil {
			return model.SubmodelDescriptor{}, false, fmt.Errorf("DBPOLICY-SMDESCPUT-DECODE: %w", err)
		}
		if response.Id != target.Identifier {
			return model.SubmodelDescriptor{}, false, fmt.Errorf("DBPOLICY-SMDESCPUT-RESULT created descriptor does not match the target")
		}
	}
	err = conditional.CommitProtectedPut(ctx, tx, target, result.existed, result.previous, result.current.Int64)
	return response, !result.existed, err
}

func runGlobalDescriptorPut(ctx context.Context, tx *sql.Tx, raw string, apply bool) (descriptorPutResult, error) {
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_global_submodel_descriptor", raw, apply)).
		Select("document", "existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return descriptorPutResult{}, fmt.Errorf("DBPOLICY-SMDESCPUT-QUERY: %w", err)
	}
	var result descriptorPutResult
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&result.document, &result.existed, &result.previous, &result.current); err != nil {
		return descriptorPutResult{}, globalDescriptorPutError(err)
	}
	return result, nil
}
