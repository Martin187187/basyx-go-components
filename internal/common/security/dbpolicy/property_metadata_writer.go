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

func propertyMetadataPatchRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return requestEnvelope{}, false
	}
	const element, metadata = "/submodel-elements/", "/$metadata"
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		req, suffix, matched := linkedSubmodelPath(op.Method, op.Path)
		return req, matched && common.IsConcreteIDShortPath(req.ElementPath) &&
			string(suffix) == "submodel-elements/"+req.ElementPath+metadata
	}
	address, ok := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !ok {
		return requestEnvelope{}, false
	}
	raw, tail, ok := strings.Cut(address, element)
	path, suffixed := strings.CutSuffix(tail, metadata)
	if !ok || !suffixed || !common.IsConcreteIDShortPath(path) {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(raw)
	if err != nil || !common.MatchesResourcePath(op.Path, SubmodelCollection+"/", id, element+path+metadata) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, ElementPath: path}, true
}

// HasPropertyMetadataUpdateGrant checks scoped admission for an addressed metadata PATCH.
func (w *Writer) HasPropertyMetadataUpdateGrant(ctx context.Context) (bool, error) {
	req, ok := propertyMetadataPatchRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.property_metadata_admission")
}

// PatchPropertyMetadata applies the signed metadata fields under the parent Submodel validator.
func (w *Writer) PatchPropertyMetadata(ctx context.Context, shell, id, path string, patch map[string]any, verification string) error {
	req, ok := propertyMetadataPatchRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != id || req.ElementPath != path {
		return common.NewErrDenied("SMREPO-PATCHSMEMETA-TARGET verified Property metadata target required")
	}
	raw, err := json.Marshal(struct {
		Patch        map[string]any `json:"patch"`
		Verification string         `json:"verification"`
	}{Patch: patch, Verification: verification})
	if err != nil {
		return common.NewErrBadRequest("SMREPO-PATCHSMEMETA-ENCODE invalid metadata payload")
	}
	digest := sha256.Sum256(raw)
	req.MutationHash = hex.EncodeToString(digest[:])
	req.WriteCondition = conditional.WriteValidatorSet(ctx)
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.patch_property_metadata", string(raw))).
		Select("previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("SMREPO-PATCHSMEMETA-QUERY: %w", err)
	}
	for attempt := 0; ; attempt++ {
		err := w.runSubmodelRootPatch(ctx, req, q, args, func(exec error) error {
			return propertyMetadataPatchError(exec, path, patch)
		})
		if attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return err
		}
	}
}

func propertyMetadataPatchError(err error, path string, patch map[string]any) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "BX001", "BX002":
			return err
		case "42501":
			if pg.Message == "ENFORCEMENT-PATCHSMEMETA-POSTSTATE" {
				return common.NewErrDenied("SMREPO-UPDSME-ABACDENIED Updated submodel element is not accessible under ABAC constraints")
			}
			return common.NewErrDenied("SMREPO-UPDSME-ABACDENIED Existing submodel element is not accessible under ABAC constraints")
		case "P0002":
			return common.NewErrNotFound("SMREPO-UPDSME-NOTFOUND Submodel-Element ID-Short: " + path)
		case "22023":
			return propertyMetadataInvalidPatch(pg.Message, patch)
		case "0A000":
			return common.NewErrServiceUnavailable("SMREPO-PATCHSMEMETA-PROFILE unqualified metadata patch")
		}
	}
	return fmt.Errorf("SMREPO-PATCHSMEMETA-EXEC: %w", err)
}

func propertyMetadataInvalidPatch(code string, patch map[string]any) error {
	switch code {
	case "ENFORCEMENT-PATCHSMEMETA-IDSHORT":
		if idShort, valid := patch["idShort"].(string); valid {
			return common.NewErrInvalidIDShort("SMREPO-PATCHSMEMETA", "Submodel element in the request body", idShort)
		}
	case "ENFORCEMENT-PATCHSMEMETA-MODELTYPE":
		return common.NewErrBadRequest("SMREPO-PATCHSMEMETA-MODELTYPEMISMATCH metadata modelType must match existing submodel element modelType")
	case "ENFORCEMENT-PATCHSMEMETA-VALUE":
		return common.NewErrBadRequest("SMREPO-METADATA-PROPVALUETYPE stored value is incompatible with the requested valueType")
	}
	return common.NewErrBadRequest("SMREPO-PATCHSMEMETA-VERIFY the resulting submodel element violates metamodel constraints")
}
