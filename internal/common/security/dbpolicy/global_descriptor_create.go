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

// CreateGlobalSubmodelDescriptor creates one independently registered descriptor.
func (w *Writer) CreateGlobalSubmodelDescriptor(ctx context.Context, descriptor model.SubmodelDescriptor) (model.SubmodelDescriptor, error) {
	if _, derived := auth.ReBACSourceFromContext(ctx); w.rebacEnabled && derived {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-DERIVATION direct creation requires an independent descriptor")
	}
	raw, err := canonicalSubmodelDescriptor(descriptor)
	if err != nil {
		return model.SubmodelDescriptor{}, err
	}
	hash := sha256.Sum256(raw)
	request := requestEnvelope{Method: http.MethodPost, Path: SubmodelDescriptorCollection, Identifier: descriptor.Id, MutationHash: hex.EncodeToString(hash[:])}
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.SubmodelDescriptor{}, err
	}
	defer func() { _ = tx.Rollback() }()
	return commitGlobalSubmodelDescriptor(ctx, tx, descriptor.Id, string(raw))
}

func commitGlobalSubmodelDescriptor(ctx context.Context, tx *sql.Tx, id, raw string) (model.SubmodelDescriptor, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.create_global_submodel_descriptor", raw)).
		Select("document", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-QUERY: %w", err)
	}
	var document []byte
	var revision int64
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&document, &revision); err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-EXEC: %w", err)
	}
	stored, err := model.DecodeStoredSubmodelDescriptor(document)
	if err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-DECODE: %w", err)
	}
	if stored.Id != id || revision <= 0 {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-RESULT expected the new descriptor and its revision")
	}
	if err = tx.Commit(); err != nil {
		return model.SubmodelDescriptor{}, fmt.Errorf("DBPOLICY-SMDESCCREATE-COMMIT: %w", err)
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindSubmodelDescriptor, id), revision)
	return stored, nil
}
