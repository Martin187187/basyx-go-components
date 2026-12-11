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

type creatorIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Collection routes with signed resource mutations.
const (
	ShellCollection              = "/shells"
	SubmodelCollection           = "/submodels"
	ConceptCollection            = "/concept-descriptions"
	SubmodelDescriptorCollection = "/submodel-descriptors"
	AASXPackageCollection        = "/packages"
)

func createFunction(route string) string {
	switch route {
	case ShellCollection:
		return "basyx_enforcement.create_shell"
	case SubmodelCollection:
		return "basyx_enforcement.create_submodel"
	case ConceptCollection:
		return "basyx_enforcement.create_concept_description"
	default:
		return ""
	}
}

func isRepositoryCreateRoute(route string) bool {
	return createFunction(route) != "" || route == auth.ShellDescriptorCollection || route == SubmodelDescriptorCollection || route == AASXPackageCollection || route == aasxAsyncCollection
}

func (req requestEnvelope) assignsCreator() bool {
	if req.MutationHash == "" {
		return false
	}
	switch req.Method {
	case http.MethodPost:
		return isRepositoryCreateRoute(req.Path) || req.Path == dppCollection || isEnvironmentUploadPath(req.Path) ||
			common.MatchesResourcePath(req.Path, auth.AssetIDLookupPattern+"/", req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, embeddedDescriptorParentPrefix, req.Identifier, embeddedDescriptorPageSuffix)
	case http.MethodPut:
		parent, child, embedded := decodeEmbeddedDescriptorPath(req.Path)
		linked, linkedPut := linkedSubmodelPutPath(req.Path)
		return common.MatchesResourcePath(req.Path, aasxPackagePrefix, req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, ConceptCollection+"/", req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, SubmodelCollection+"/", req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, ShellCollection+"/", req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, auth.ShellDescriptorCollection+"/", req.Identifier, "") ||
			common.MatchesResourcePath(req.Path, SubmodelDescriptorCollection+"/", req.Identifier, "") ||
			(embedded && parent == req.ShellIdentifier && child == req.Identifier) ||
			(linkedPut && linked.ShellIdentifier == req.ShellIdentifier && linked.Identifier == req.Identifier)
	default:
		return false
	}
}

// HasRepositoryCreateGrant checks the repository selected by the authenticated collection POST.
func (w *Writer) HasRepositoryCreateGrant(ctx context.Context) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPost || !isRepositoryCreateRoute(op.Path) {
		return false, nil
	}
	return w.hasMutationGrant(ctx, requestEnvelope{Method: http.MethodPost, Path: op.Path}, "basyx_enforcement.repository_create_admission")
}

// HasResourceMutationGrant resolves relationship admission for the bound direct DELETE or PUT.
func (w *Writer) HasResourceMutationGrant(ctx context.Context) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok {
		return false, nil
	}
	for _, collection := range []string{SubmodelCollection, ShellCollection, ConceptCollection, SubmodelDescriptorCollection, auth.AssetIDLookupPattern} {
		raw, found := strings.CutPrefix(op.Path, collection+"/")
		if !found {
			continue
		}
		id, err := common.DecodeAPIIdentifier(raw)
		if err != nil || !common.MatchesResourcePath(op.Path, collection+"/", id, "") {
			return false, nil
		}
		request := requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id}
		switch {
		case op.Method == http.MethodDelete && collection == SubmodelDescriptorCollection:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.global_submodel_descriptor_delete_admission")
		case op.Method == http.MethodDelete:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.resource_delete_admission")
		case op.Method == http.MethodPost && collection == auth.AssetIDLookupPattern:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.discovery_post_admission")
		case op.Method == http.MethodPut && collection == ShellCollection:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_put_admission")
		case op.Method == http.MethodPut && collection == SubmodelCollection:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.direct_submodel_put_admission")
		case op.Method == http.MethodPut && collection == ConceptCollection:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.concept_put_admission")
		case op.Method == http.MethodPut && collection == SubmodelDescriptorCollection:
			return w.hasMutationGrant(ctx, request, "basyx_enforcement.global_submodel_descriptor_put_admission")
		}
	}
	return false, nil
}

// HasSubmodelValueUpdateGrant checks update authority over the addressed Submodel.
func (w *Writer) HasSubmodelValueUpdateGrant(ctx context.Context) (bool, error) {
	return w.hasSubmodelPatchGrant(ctx, "/$value")
}

// HasSubmodelMetadataUpdateGrant checks scoped update authority over Submodel metadata.
func (w *Writer) HasSubmodelMetadataUpdateGrant(ctx context.Context) (bool, error) {
	target, ok := submodelDocumentPatch(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, target, "basyx_enforcement.submodel_values_admission")
}

func submodelDocumentPatch(ctx context.Context) (requestEnvelope, bool) {
	for _, suffix := range []string{"", "/$metadata", "/$signed"} {
		if request, ok := submodelRootPatch(ctx, suffix); ok {
			return request, true
		}
	}
	return requestEnvelope{}, false
}

func (w *Writer) hasSubmodelPatchGrant(ctx context.Context, suffix string) (bool, error) {
	target, ok := submodelRootPatch(ctx, suffix)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, target, "basyx_enforcement.submodel_values_admission")
}

func submodelRootPatch(ctx context.Context, suffix string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return requestEnvelope{}, false
	}
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		req, representation, linked := linkedSubmodelPath(op.Method, op.Path)
		routeSuffix := ""
		if representation != LinkedFull {
			routeSuffix = "/" + string(representation)
		}
		return req, linked && routeSuffix == suffix && req.ElementPath == "" && !strings.HasSuffix(op.Path, "/")
	}
	raw, found := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !found {
		return requestEnvelope{}, false
	}
	raw, found = strings.CutSuffix(raw, suffix)
	if !found {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(raw)
	if err != nil || !common.MatchesResourcePath(op.Path, SubmodelCollection+"/", id, suffix) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id}, true
}

func (w *Writer) hasMutationGrant(ctx context.Context, request requestEnvelope, function string) (bool, error) {
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var allowed bool
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func(function)).ToSQL()
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
	}
	if err != nil {
		return false, fmt.Errorf("DBPOLICY-MUTATION-ADMISSION: %w", err)
	}
	return allowed, nil
}

// DeleteResource locks the signed target and applies any HTTP precondition before committing its removal.
func (w *Writer) DeleteResource(ctx context.Context, collection, identifier string) error {
	var kind conditional.Kind
	function := "basyx_enforcement.delete_resource"
	switch collection {
	case ShellCollection:
		kind = conditional.KindAAS
	case SubmodelCollection:
		kind = conditional.KindSubmodel
	case ConceptCollection:
		kind = conditional.KindConceptDescription
	case SubmodelDescriptorCollection:
		kind = conditional.KindSubmodelDescriptor
		function = "basyx_enforcement.delete_global_submodel_descriptor"
	case auth.AssetIDLookupPattern:
		kind = conditional.KindDiscoveryEntry
	case AASXPackageCollection:
		kind = conditional.KindAASXPackage
	default:
		return fmt.Errorf("DBPOLICY-DELETE-COLLECTION unknown deletion route")
	}
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodDelete ||
		(!common.MatchesResourcePath(op.Path, collection+"/", identifier, "") &&
			(collection != SubmodelCollection || !matchesSubmodelWriteResource(op.Path, identifier))) {
		return fmt.Errorf("DBPOLICY-DELETE-TARGET verified resource target required")
	}
	hash := sha256.Sum256(nil)
	tx, err := w.beginOperation(ctx, requestEnvelope{Method: http.MethodDelete, Path: op.Path, Identifier: identifier, MutationHash: hex.EncodeToString(hash[:])}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return conditional.CommitProtectedDelete(ctx, tx, conditional.Ref(kind, identifier), func(remove bool) (int64, error) {
		query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func(function, remove)).Prepared(true).ToSQL()
		if err != nil {
			return 0, fmt.Errorf("DBPOLICY-DELETE-QUERY: %w", err)
		}
		var revision int64
		err = tx.QueryRowContext(ctx, query, args...).Scan(&revision)
		switch {
		case err == nil:
			return revision, nil
		case common.IsPostgresErrorCode(err, "42501"):
			return 0, common.NewErrDenied("DBPOLICY-DELETE-DENIED resource deletion denied")
		case common.IsPostgresErrorCode(err, "P0002"):
			if kind == conditional.KindSubmodel {
				return 0, common.NewErrNotFound("SMREPO-DELSM-NOTFOUND Submodel with ID '" + identifier + "' not found")
			}
			return 0, common.NewErrNotFound("DBPOLICY-DELETE-MISSING resource not found")
		case common.IsPostgresErrorCode(err, "0A000"):
			return 0, common.NewErrServiceUnavailable("DBPOLICY-DELETE-SHAPE unqualified physical deletion")
		default:
			return 0, fmt.Errorf("DBPOLICY-DELETE-EXEC: %w", err)
		}
	})
}

// PatchSubmodelValues commits an authenticated value-only update and its revision as one operation.
func (w *Writer) PatchSubmodelValues(ctx context.Context, id, raw string) error {
	target, ok := submodelRootPatch(ctx, "/$value")
	return w.patchSubmodelRoot(ctx, id, raw, target, ok, "basyx_enforcement.patch_submodel_property_values",
		"DBPOLICY-SMVALUEPATCH", func(err error) error { return submodelValueUpdateError(err, raw) })
}

// PatchSubmodelDocument commits the qualified metadata or full PATCH with its validator.
func (w *Writer) PatchSubmodelDocument(ctx context.Context, id, raw string) error {
	target, ok := submodelDocumentPatch(ctx)
	return w.patchSubmodelRoot(ctx, id, raw, target, ok, "basyx_enforcement.patch_submodel_document",
		"DBPOLICY-SMMETAPATCH", submodelMetadataUpdateError)
}

func (w *Writer) patchSubmodelRoot(ctx context.Context, id, raw string, request requestEnvelope, ok bool, method, code string, mapError func(error) error) error {
	if !ok || request.Identifier != id {
		return fmt.Errorf("%s-TARGET verified Submodel target required", code)
	}
	hash := sha256.Sum256([]byte(raw))
	request.MutationHash = hex.EncodeToString(hash[:])
	request.WriteCondition = conditional.WriteValidatorSet(ctx)
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func(method, raw)).
		Select("previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("%s-QUERY: %w", code, err)
	}
	for attempt := 0; ; attempt++ {
		err = w.runSubmodelRootPatch(ctx, request, query, args, mapError)
		if request.ShellIdentifier == "" || attempt >= 2 || ctx.Err() != nil ||
			!common.IsPostgresErrorCode(err, "40001") && !common.IsPostgresErrorCode(err, "40P01") {
			return err
		}
	}
}

func (w *Writer) runSubmodelRootPatch(ctx context.Context, request requestEnvelope, query string, args []any, mapError func(error) error) error {
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var before, after int64
	var accepted bool
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&before, &after, &accepted); err != nil {
		return mapError(err)
	}
	target := conditional.Ref(conditional.KindSubmodel, request.Identifier)
	if !accepted {
		return conditional.RejectedExistingWrite(ctx, strings.Trim(conditional.ConcurrencyETag(target, before), "\""))
	}
	return conditional.CommitProtectedUpdate(ctx, tx, target, before, after)
}

func submodelMetadataUpdateError(err error) error {
	switch {
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("SMREPO-UPDSM-ABACDENIED prospective submodel is not accessible under ABAC constraints")
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("DBPOLICY-SMMETAPATCH-MISSING Submodel not found")
	case common.IsPostgresErrorCode(err, "22023"):
		return common.NewErrBadRequest("DBPOLICY-SMMETAPATCH-PROPERTIES invalid scalar metadata")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("DBPOLICY-SMMETAPATCH-SHAPE unqualified metadata patch")
	default:
		return fmt.Errorf("DBPOLICY-SMMETAPATCH-EXEC: %w", err)
	}
}

func submodelValueUpdateError(err error, raw string) error {
	if linked := linkedSubmodelValueUpdateError(err, raw); linked != nil {
		return linked
	}
	switch {
	case common.IsPostgresErrorCode(err, "42501"):
		return common.NewErrDenied("DBPOLICY-SMVALUEPATCH-DENIED Submodel value update denied")
	case common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("DBPOLICY-SMVALUEPATCH-MISSING Submodel or element not found")
	case common.IsPostgresErrorCode(err, "22023"):
		return common.NewErrBadRequest("DBPOLICY-SMVALUEPATCH-INPUT invalid scalar for the stored Property type")
	case common.IsPostgresErrorCode(err, "0A000"):
		return common.NewErrServiceUnavailable("DBPOLICY-SMVALUEPATCH-SHAPE unqualified value projection or policy")
	default:
		return fmt.Errorf("DBPOLICY-SMVALUEPATCH-EXEC: %w", err)
	}
}

// PutConcept replaces or creates the signed Concept Description and commits its revision and any creator relationship.
func (w *Writer) PutConcept(ctx context.Context, identifier, raw string, proposedIDShort *string) (bool, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, ConceptCollection+"/", identifier, "") {
		return false, fmt.Errorf("DBPOLICY-PUTCD-TARGET verified concept target required")
	}
	hash := sha256.Sum256([]byte(raw))
	digest := hex.EncodeToString(hash[:])
	tx, err := w.beginOperation(ctx, requestEnvelope{Method: http.MethodPut, Path: op.Path, Identifier: identifier, MutationHash: digest, ProposedIDShort: proposedIDShort}, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindConceptDescription, identifier)
	var expected *bool
	if conditional.EvaluatesPreconditions(ctx) {
		observation, err := runConceptPut(ctx, tx, digest, false, nil)
		if err != nil {
			return false, err
		}
		if err = conditional.CheckProtectedPut(ctx, target, observation.existed, observation.previous); err != nil {
			return false, err
		}
		expected = &observation.existed
	}
	written, err := runConceptPut(ctx, tx, raw, true, expected)
	if err != nil {
		return false, err
	}
	if !written.current.Valid {
		if err = conditional.CheckProtectedPut(ctx, target, written.existed, written.previous); err != nil {
			return false, err
		}
		written, err = runConceptPut(ctx, tx, raw, true, &written.existed)
		if err != nil {
			return false, err
		}
	}
	return written.existed, conditional.CommitProtectedPut(ctx, tx, target, written.existed, written.previous, written.current.Int64)
}

type conceptPutResult struct {
	existed  bool
	previous int64
	current  sql.NullInt64
}

func runConceptPut(ctx context.Context, tx *sql.Tx, raw string, apply bool, expected *bool) (conceptPutResult, error) {
	var result conceptPutResult
	query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.put_concept_description", raw, apply, expected)).
		Select("existed", "previous_revision", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return result, fmt.Errorf("DBPOLICY-PUTCD-QUERY: %w", err)
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(&result.existed, &result.previous, &result.current)
	if common.IsPostgresErrorCode(err, "42501") {
		return result, common.NewErrDenied("DBPOLICY-PUTCD-DENIED replacement denied")
	}
	if err != nil {
		return result, fmt.Errorf("DBPOLICY-PUTCD-EXEC: %w", err)
	}
	return result, nil
}

// CreateResource binds the complete SDK document and returns its committed revision.
func (w *Writer) CreateResource(ctx context.Context, route, identifier, raw string) (int64, error) {
	function := createFunction(route)
	if function == "" {
		return 0, fmt.Errorf("DBPOLICY-CREATE-ROUTE unknown creation route")
	}
	if _, derived := auth.ReBACSourceFromContext(ctx); w.rebacEnabled && derived {
		return 0, fmt.Errorf("DBPOLICY-CREATE-DERIVATION direct creation requires an independent resource")
	}
	hash := sha256.Sum256([]byte(raw))
	tx, err := w.beginOperation(ctx, requestEnvelope{Method: http.MethodPost, Path: route, Identifier: identifier, MutationHash: hex.EncodeToString(hash[:])}, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect("postgres").Select(goqu.Func(function, raw)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("DBPOLICY-CREATE-QUERY: %w", err)
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&revision); err != nil {
		return 0, fmt.Errorf("DBPOLICY-CREATE-EXEC: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("DBPOLICY-CREATE-COMMIT: %w", err)
	}
	return revision, nil
}
