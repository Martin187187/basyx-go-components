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
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

func submodelElementPost(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost {
		return requestEnvelope{}, false
	}
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		return linkedSubmodelElementPost(op.Method, op.Path)
	}
	const elements = "/submodel-elements"
	part, found := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !found {
		return requestEnvelope{}, false
	}
	raw, tail, found := strings.Cut(part, elements)
	parent, nested := strings.CutPrefix(tail, "/")
	if tail != "" && (!nested || parent == "" || strings.Contains(parent, "/")) {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(raw)
	if !found || err != nil || !common.MatchesResourcePath(op.Path, SubmodelCollection+"/", id, elements+tail) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, ElementPath: parent}, true
}

func linkedSubmodelElementPost(method, path string) (requestEnvelope, bool) {
	req, representation, ok := linkedSubmodelPath(method, path)
	if !ok {
		return requestEnvelope{}, false
	}
	if representation == LinkedElementFull ||
		common.IsConcreteIDShortPath(req.ElementPath) && string(representation) == "submodel-elements/"+req.ElementPath {
		return req, true
	}
	return requestEnvelope{}, false
}

// LinkedSubmodelWriteFailure identifies a denied Shell or absent linked membership.
func LinkedSubmodelWriteFailure(err error) LinkedDisposition {
	switch {
	case common.IsPostgresErrorCode(err, "BX001"):
		return LinkedShellHidden
	case common.IsPostgresErrorCode(err, "BX002"):
		return LinkedReferenceAbsent
	default:
		return ""
	}
}

// HasSubmodelElementAppendGrant checks the scoped UPDATE relationship on the owning Submodel.
func (w *Writer) HasSubmodelElementAppendGrant(ctx context.Context) (bool, error) {
	req, ok := submodelElementPost(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.submodel_property_append_admission")
}

// AppendSubmodelElement appends the signed Property and commits its parent revision.
func (w *Writer) AppendSubmodelElement(ctx context.Context, id, parent string, raw []byte) (string, error) {
	req, ok := submodelElementPost(ctx)
	if !ok || req.Identifier != id || req.ElementPath != parent {
		return "", fmt.Errorf("DBPOLICY-APPENDSME-TARGET verified Submodel element collection required")
	}
	hash := sha256.Sum256(raw)
	req.MutationHash = hex.EncodeToString(hash[:])
	req.WriteCondition = conditional.WriteValidatorSet(ctx)
	query, args, err := goqu.Dialect(common.Dialect).
		From(goqu.Func("basyx_enforcement.append_submodel_property", string(raw))).
		Select("previous_revision", "current_revision", "accepted", "created_path").Prepared(true).ToSQL()
	if err != nil {
		return "", fmt.Errorf("DBPOLICY-APPENDSME-QUERY: %w", err)
	}
	for attempt := 0; ; attempt++ {
		path, err := w.appendSubmodelElement(ctx, req, query, args)
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return path, err
		}
	}
}

func (w *Writer) appendSubmodelElement(ctx context.Context, req requestEnvelope, query string, args []any) (string, error) {
	tx, err := w.beginOperation(ctx, req, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var previous, current int64
	var accepted bool
	var path sql.NullString
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&previous, &current, &accepted, &path); err != nil {
		return "", fmt.Errorf("DBPOLICY-APPENDSME-EXEC: %w", err)
	}
	target := conditional.Ref(conditional.KindSubmodel, req.Identifier)
	if !accepted {
		return "", conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(target, previous), "\""))
	}
	if !path.Valid || path.String == "" {
		return "", fmt.Errorf("DBPOLICY-APPENDSME-PATH missing committed element path")
	}
	if err = conditional.CommitProtectedUpdate(ctx, tx, target, previous, current); err != nil {
		return "", err
	}
	return path.String, nil
}
