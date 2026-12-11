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
	"encoding/hex"
	"encoding/json"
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

func namedElementWriteRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || (op.Method != http.MethodPut && op.Method != http.MethodPatch) {
		return requestEnvelope{}, false
	}
	const element = "/submodel-elements/"
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		req, suffix, matched := linkedSubmodelPath(op.Method, op.Path)
		return req, matched && common.IsConcreteIDShortPath(req.ElementPath) && string(suffix) == "submodel-elements/"+req.ElementPath
	}
	address, ok := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !ok {
		return requestEnvelope{}, false
	}
	raw, path, ok := strings.Cut(address, element)
	if !ok || !common.IsConcreteIDShortPath(path) {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(raw)
	if err != nil || !common.MatchesResourcePath(op.Path, SubmodelCollection+"/", id, element+path) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, ElementPath: path}, true
}

// HasNamedElementWriteGrant checks scoped admission for the full addressed element operation.
func (w *Writer) HasNamedElementWriteGrant(ctx context.Context) (bool, error) {
	req, ok := namedElementWriteRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.named_element_write_admission")
}

// MutateNamedElement writes the sealed element or creates a qualified Property at the PUT target.
func (w *Writer) MutateNamedElement(ctx context.Context, shell, id, path, method string, body any, verification string) (bool, error) {
	req, ok := namedElementWriteRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != id || req.ElementPath != path || req.Method != method {
		return false, common.NewErrDenied("SMREPO-WRITESME-TARGET verified element target required")
	}
	raw, err := json.Marshal(struct {
		Element      any    `json:"element"`
		Verification string `json:"verification"`
	}{Element: body, Verification: verification})
	if err != nil {
		return false, common.NewErrBadRequest("SMREPO-WRITESME-ENCODE invalid element payload")
	}
	digest := sha256.Sum256(raw)
	req.MutationHash = hex.EncodeToString(digest[:])
	req.WriteCondition = conditional.WriteValidatorSet(ctx)
	if req.Method == http.MethodPut {
		req.MissingWriteCondition = conditional.WriteValidatorSetForMissingAddress(ctx)
	}
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.mutate_named_element", string(raw), req.Method)).
		Select("existed", "previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return false, fmt.Errorf("SMREPO-WRITESME-QUERY: %w", err)
	}
	for attempt := 0; ; attempt++ {
		existed, err := w.commitNamedElement(ctx, req, q, args)
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return existed, err
		}
	}
}

func (w *Writer) commitNamedElement(ctx context.Context, req requestEnvelope, query string, args []any) (bool, error) {
	tx, err := w.beginOperation(ctx, req, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var previous, current int64
	var existed, accepted bool
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&existed, &previous, &current, &accepted); err != nil {
		return false, namedElementWriteError(req, err)
	}
	ref := conditional.Ref(conditional.KindSubmodel, req.Identifier)
	if req.Method == http.MethodPut {
		conditional.SetAddressedExistence(ctx, ref, existed)
	}
	if !accepted {
		return false, conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(ref, previous), `"`))
	}
	if req.Method == http.MethodPut {
		return existed, conditional.CommitProtectedPut(ctx, tx, ref, true, previous, current)
	}
	return true, conditional.CommitProtectedUpdate(ctx, tx, ref, previous, current)
}

func namedElementWriteError(req requestEnvelope, err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return fmt.Errorf("SMREPO-WRITESME-EXEC: %w", err)
	}
	switch pg.Code {
	case "BX001", "BX002":
		return err
	case "P0002":
		return namedElementNotFound(req)
	case "BX404":
		return namedElementMissingParent(req, pg.Message)
	case "BX400":
		return common.NewErrBadRequest("SMREPO-ADDSMEBYPATH-BADPARENT Parent element does not support child elements")
	case "42501":
		return namedElementDenied(req, pg.Message)
	case "22023":
		if pg.Message == "ENFORCEMENT-WRITESME-IDSHORT-MISMATCH" {
			return common.NewErrBadRequest("SMREPO-PUTSME-BADREQUEST Payload idShort must match path idShort when creating")
		}
		return common.NewErrBadRequest("SMREPO-WRITESME-INPUT invalid resulting Property")
	case "0A000":
		return common.NewErrServiceUnavailable("SMREPO-WRITESME-PROFILE unqualified named element input or storage")
	default:
		return fmt.Errorf("SMREPO-WRITESME-EXEC: %w", err)
	}
}

func namedElementNotFound(req requestEnvelope) error {
	return common.NewErrNotFound("SubmodelElement with idShort or path '" + req.ElementPath + "' not found in submodel '" + req.Identifier + "'")
}

func namedElementMissingParent(req requestEnvelope, message string) error {
	if message == "ENFORCEMENT-APPENDSME-PARENT-MISSING" {
		i := strings.LastIndex(req.ElementPath, ".")
		if i >= 0 {
			return common.NewErrNotFound("SMREPO-ADDSMEBYPATH-PARENTNOTFOUND Submodel element with path '" + req.ElementPath[:i] + "' not found")
		}
	}
	if req.Method == http.MethodPatch {
		return common.NewErrNotFound(req.Identifier)
	}
	return common.NewErrNotFound("SMREPO-PUTSME-SMNOTFOUND Submodel with ID '" + req.Identifier + "' not found")
}

func namedElementDenied(req requestEnvelope, message string) error {
	if req.Method == http.MethodPatch {
		if message == "ENFORCEMENT-WRITESME-PRESTATE" {
			return namedElementNotFound(req)
		}
		return common.NewErrDenied("SMREPO-UPDSME-ABACDENIED Updated submodel element is not accessible under ABAC constraints")
	}
	if message == "ENFORCEMENT-WRITESME-PRESTATE" {
		return common.NewErrDenied("SMREPO-PUTSME-ABACDENIED Existing submodel element is not accessible under ABAC constraints")
	}
	return common.NewErrDenied("SMREPO-PUTSME-ABACDENIED Written submodel element is not accessible under ABAC constraints")
}
