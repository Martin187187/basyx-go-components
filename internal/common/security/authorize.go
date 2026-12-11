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
// Author: Martin Stemmer ( Fraunhofer IESE )

package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

// ABACSettings defines the configuration used to enable and control
// Attribute-Based Access Control.
//
// Enabled: toggles ABAC enforcement.
// Model: provides the AccessModel that evaluates authorization rules.
type ABACSettings struct {
	finiteIdentifierAdmission func(string) bool
	Enabled                   bool
	EnableImplicitCasts       bool
	Model                     *AccessModel
	ModelProvider             AccessModelProvider
	// DenyAsNotFoundPrefixes hides denied requests below sensitive route
	// prefixes by returning 404 instead of 403.
	DenyAsNotFoundPrefixes []string
	// ReBAC optionally adds relationship-based grants for covered routes that
	// ABAC does not allow unconditionally. Nil keeps ABAC-only behavior.
	ReBAC ReBACResolver
}

// Resource represents the target object of an authorization request.
//
// Type: describes the kind of resource (e.g., "AAS").
// Tenant: identifies the organization or owner of the resource.
// Attrs: contains arbitrary key-value pairs used during policy evaluation.
type Resource struct {
	Type   string
	Tenant string
	Attrs  map[string]any
}

const (
	// filterKey stores query filter restrictions inside the request context.
	filterKey ctxKey = "queryFilter"
	// authorizationDecisionKey stores the ABAC decision made for the request.
	authorizationDecisionKey ctxKey = "authorizationDecision"
	// selectedFormulaRightKey records the right selected for an upsert operation.
	selectedFormulaRightKey ctxKey = "selectedFormulaRight"
)

// ResolveResource extracts a Resource from an HTTP request.
type ResolveResource func(r *http.Request) (Resource, error)

// AuthorizationDecision records the ABAC decision available to audit middleware.
type AuthorizationDecision struct {
	Result        string
	PolicyID      string
	MatchedRuleID string
}

// AccessModelProvider supplies the currently active compiled ABAC model.
//
// Implementations are expected to be concurrency-safe because the ABAC
// middleware calls ActiveAccessModel for every protected request. Repository
// backed deployments use this hook to atomically swap compiled policies only
// after a policy activation transaction commits.
type AccessModelProvider interface {
	ActiveAccessModel() *AccessModel
}

// ABACMiddleware returns an HTTP middleware handler that enforces attribute-based
// authorization based on the provided ABACSettings.
//
// If ABAC is disabled, the next handler is executed without checks.
// If enabled, Claims must be present in context or the request is rejected.
// If the model denies access, a 403 Forbidden is returned.
func ABACMiddleware(settings ABACSettings) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !settings.Enabled {
				next.ServeHTTP(w, r)
				return
			}

			policyPath, err := canonicalAuthorizationPath(r.URL)
			if err != nil {
				_ = common.WriteErrorResponse(w, err, http.StatusBadRequest, "Middleware", "ABACMiddleware", "InvalidPath")
				return
			}

			claims := FromContext(r)
			if claims == nil {
				_ = common.WriteErrorResponse(
					w,
					errors.New("missing claims context"),
					http.StatusUnauthorized,
					"Middleware",
					"ABACMiddleware",
					"MissingClaims",
				)
				return
			}

			model := activeAccessModel(settings)
			if model == nil {
				_ = common.WriteErrorResponse(
					w,
					errors.New("resource resolution failed"),
					http.StatusForbidden,
					"Middleware",
					"ABACMiddleware",
					"ResourceResolution",
				)
				return
			}
			serveAuthorizedRequest(w, r, next, settings, model, claims, policyPath)
		})
	}
}

// serveAuthorizedRequest evaluates the request. policyPath is the canonical
// authorization path matched against ROUTE patterns; routePath is the path the
// router matches and is used to map the request to rights.
func serveAuthorizedRequest(
	w http.ResponseWriter,
	r *http.Request,
	next http.Handler,
	settings ABACSettings,
	model *AccessModel,
	claims Claims,
	policyPath string,
) {
	routePath := r.URL.Path
	if r.URL.RawPath != "" {
		routePath = r.URL.RawPath
	}
	opts := grammar.DefaultSimplifyOptions()
	opts.EnableImplicitCasts = settings.EnableImplicitCasts
	session := newAuthorizationSession(model, claims, nil, opts)
	session.omitResponseFilters = operationOmitsResponseFilters(r.Method, model.basePath, routePath)
	indexed := indexedIdentifierRequest(settings.finiteIdentifierAdmission, r.Method, model.basePath, policyPath, routePath)
	evaluation := session.evaluateRequestRoute(r.Method, policyPath, routePath, indexed)

	environment := session.evaluateEnvironment(r.Method, policyPath, routePath)
	if cfg, ok := common.ConfigFromContext(r.Context()); ok && cfg.PolicyEnforcementEnabled {
		op := RequestOperation{Method: r.Method, Path: normalizeRoutePath(stripBasePath(model.basePath, policyPath))}
		r = r.WithContext(context.WithValue(r.Context(), requestOperationKey{}, op))
	}
	outcome, route, grants := resolveReBAC(r, settings, session, evaluation, routePath, policyPath)
	if outcome == reBACOutcomeDeferredPoint {
		op, _ := OperationFromContext(r.Context())
		op.deferredRelationship = true
		op.requireRelationship = !evaluation.Allowed
		r = r.WithContext(context.WithValue(r.Context(), requestOperationKey{}, op))
	}
	switch outcome {
	case reBACOutcomeManagement:
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reBACRouteContextKey{}, route)))
		return
	case reBACOutcomeUnavailable:
		writeReBACUnavailable(w, r)
		return
	case reBACOutcomeGranted, reBACOutcomeGuardedPoint, reBACOutcomeDeferredPoint, reBACOutcomeEmptyList:
		evaluation = reBACGrantedEvaluation(evaluation, route.Rights)
	}

	evaluation = environment.admit(evaluation)
	if !evaluation.Allowed {
		writeABACDenied(w, r, settings, model, evaluation, policyPath, routePath)
		return
	}

	ctx := r.Context()
	if outcome != reBACOutcomeDeferredPoint {
		ctx = ContextWithAuthorizationDecision(ctx, AuthorizationDecision{
			Result:        string(DecisionAllow),
			PolicyID:      evaluation.PolicyID,
			MatchedRuleID: decisionRuleID(evaluation.MatchedRuleID, outcome),
		})
	}
	if evaluation.QueryFilter != nil {
		ctx = context.WithValue(ctx, filterKey, evaluation.QueryFilter)
	}
	session = session.withOuterAccess(accessViewFromEvaluation("", evaluation))
	ctx = context.WithValue(ctx, authorizationSessionContextKey{}, session)
	if environment != nil {
		ctx = context.WithValue(ctx, environmentAuthorizationContextKey{}, environment)
	}
	if outcome == reBACOutcomeGranted {
		ctx = WithReBACGrants(ctx, grants)
	}
	if outcome == reBACOutcomeGranted || outcome == reBACOutcomeGuardedPoint {
		ctx = context.WithValue(ctx, reBACRouteContextKey{}, route)
	}
	if state, ok := settings.ReBAC.(ReBACState); ok {
		ctx = WithReBACState(ctx, state)
	}

	next.ServeHTTP(w, r.WithContext(ctx))
}

func decisionRuleID(matchedRuleID string, outcome reBACOutcome) string {
	if (outcome != reBACOutcomeGranted && outcome != reBACOutcomeGuardedPoint) || matchedRuleID == ReBACDecisionRuleID {
		return matchedRuleID
	}
	if matchedRuleID == "" {
		return ReBACDecisionRuleID
	}
	return matchedRuleID + "," + ReBACDecisionRuleID
}

func writeABACDenied(
	w http.ResponseWriter,
	r *http.Request,
	settings ABACSettings,
	model *AccessModel,
	evaluation AuthorizationEvaluation,
	policyPath string,
	routePath string,
) {
	if evaluation.Reason == DecisionRouteNotFound {
		component := routerErrorComponent(model)
		if model.routeExistsForAnyMethod(routePath) {
			common.WriteRouterMethodNotAllowed(w, component)
			return
		}
		common.WriteRouterNotFound(w, component)
		return
	}
	if denyAsNotFound(settings, policyPath) {
		common.WriteRouterNotFound(w, routerErrorComponent(model))
		return
	}

	slog.ErrorContext(
		r.Context(),
		"ABAC access denied",
		"error.code", "SECURITY-ABACMIDDLEWARE-DENIED",
		"reason", evaluation.Reason,
	)

	if err := common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied"); err != nil {
		slog.ErrorContext(r.Context(), "access denial response encoding failed", "error.code", "SECURITY-ABACMIDDLEWARE-ENCODERESPONSE", "error", err)
	}
}

func denyAsNotFound(settings ABACSettings, requestPath string) bool {
	for _, prefix := range settings.DenyAsNotFoundPrefixes {
		if pathMatchesPrefix(requestPath, prefix) {
			return true
		}
	}
	return false
}

func pathMatchesPrefix(requestPath string, prefix string) bool {
	cleanPath := "/" + strings.Trim(strings.TrimSpace(requestPath), "/")
	cleanPrefix := "/" + strings.Trim(strings.TrimSpace(prefix), "/")
	if cleanPrefix == "/" {
		return false
	}
	return cleanPath == cleanPrefix || strings.HasPrefix(cleanPath, cleanPrefix+"/")
}

func activeAccessModel(settings ABACSettings) *AccessModel {
	if settings.ModelProvider != nil {
		return settings.ModelProvider.ActiveAccessModel()
	}
	return settings.Model
}

func routerErrorComponent(model *AccessModel) string {
	if component := common.RouterErrorComponent(model.apiRouter); component != "" {
		return component
	}
	return "Middleware"
}

type requestOperationKey struct{}

// RequestOperation records the verified router operation before persistence.
type RequestOperation struct {
	Method               string
	Path                 string
	deferredRelationship bool
	requireRelationship  bool
}

// RelationshipRequirement reports whether the protected read must prove a grant and whether admission is deferred to that read.
func (op RequestOperation) RelationshipRequirement() (required, deferred bool) {
	return op.requireRelationship, op.deferredRelationship
}

// ElementReadPattern is the addressed standalone SubmodelElement resource.
const ElementReadPattern = "/submodels/{submodelIdentifier}/submodel-elements/{idShortPath}"

// SubmodelReferencePattern is the direct GET for one Submodel reference.
const SubmodelReferencePattern = "/submodels/{submodelIdentifier}/$reference"

// SubmodelMetadataPattern is the direct GET for one Submodel’s metadata.
const SubmodelMetadataPattern = "/submodels/{submodelIdentifier}/$metadata"

// SubmodelRootPathPattern lists all paths in an addressed Submodel.
const SubmodelRootPathPattern = "/submodels/{submodelIdentifier}/$path"

// SubmodelRootValuePattern is the direct route to an addressed Submodel's values.
const SubmodelRootValuePattern = "/submodels/{submodelIdentifier}/$value"

// SubmodelElementPathPagePattern pages the paths of an addressed Submodel's elements.
const SubmodelElementPathPagePattern = "/submodels/{submodelIdentifier}/submodel-elements/$path"

// SubmodelElementReferencePagePattern lists the references of the addressed Submodel’s top-level elements.
const SubmodelElementReferencePagePattern = "/submodels/{submodelIdentifier}/submodel-elements/$reference"

// SubmodelElementMetadataPagePattern lists metadata for the addressed Submodel’s top-level elements.
const SubmodelElementMetadataPagePattern = "/submodels/{submodelIdentifier}/submodel-elements/$metadata"

// SubmodelElementFullPagePattern pages the addressed Submodel's top-level element trees.
const SubmodelElementFullPagePattern = "/submodels/{submodelIdentifier}/submodel-elements"

// SubmodelResourcePattern addresses one Submodel.
const SubmodelResourcePattern = "/submodels/{submodelIdentifier}"

// SubmodelElementItemPattern addresses one Submodel element or its child placement.
const SubmodelElementItemPattern = "/submodels/{submodelIdentifier}/submodel-elements/{idShortPath}"

// SubmodelElementValuePagePattern pages the addressed Submodel's top-level element values.
const SubmodelElementValuePagePattern = "/submodels/{submodelIdentifier}/submodel-elements/$value"

// ShellResourcePattern is the addressed Shell route.
const ShellResourcePattern = "/shells/{aasIdentifier}"

// ShellReferencePattern is the direct AAS model-reference operation.
const ShellReferencePattern = "/shells/{aasIdentifier}/$reference"

// LinkedSubmodelReferencePattern reads the reference of one Submodel through its enclosing Shell.
const LinkedSubmodelReferencePattern = "/shells/{aasIdentifier}/submodels/{submodelIdentifier}/$reference"

// LinkedSubmodelMetadataPattern reads metadata of one Submodel through its enclosing Shell.
const LinkedSubmodelMetadataPattern = "/shells/{aasIdentifier}/submodels/{submodelIdentifier}/$metadata"

// LinkedSubmodelPathsPattern reads the paths of one Submodel through its enclosing Shell.
const LinkedSubmodelPathsPattern = "/shells/{aasIdentifier}/submodels/{submodelIdentifier}/$path"

// LinkedSubmodelValuePattern reads authorized values from one Submodel through its enclosing Shell.
const LinkedSubmodelValuePattern = "/shells/{aasIdentifier}/submodels/{submodelIdentifier}/$value"

// LinkedSubmodelPattern reads a Submodel through its enclosing Shell.
const LinkedSubmodelPattern = "/shells/{aasIdentifier}/submodels/{submodelIdentifier}"

// LinkedElementFullPattern reads a page of element trees through the enclosing Shell.
const LinkedElementFullPattern = LinkedSubmodelPattern + "/submodel-elements"

// LinkedElementValuePattern reads a page of element values through the enclosing Shell.
const LinkedElementValuePattern = LinkedElementFullPattern + "/$value"

// LinkedElementMetadataPattern reads top-level element metadata through the enclosing Shell.
const LinkedElementMetadataPattern = LinkedSubmodelPattern + "/submodel-elements/$metadata"

// LinkedElementReferencePattern reads top-level element references through the enclosing Shell.
const LinkedElementReferencePattern = LinkedSubmodelPattern + "/submodel-elements/$reference"

// LinkedElementPathsPattern reads the element paths of a Submodel through its enclosing Shell.
const LinkedElementPathsPattern = LinkedSubmodelPattern + "/submodel-elements/$path"

// LinkedElementReadPattern identifies one addressed element through its enclosing Shell.
const LinkedElementReadPattern = LinkedElementFullPattern + "/{idShortPath}"

// IsProtectedSubmodelWrite identifies the fixed direct Submodel mutations.
func IsProtectedSubmodelWrite(method, pattern string) bool {
	switch method + " " + pattern {
	case "POST /submodels", "POST " + SubmodelElementFullPagePattern, "POST " + SubmodelElementItemPattern,
		"DELETE " + SubmodelResourcePattern, "DELETE " + SubmodelElementItemPattern, "DELETE " + SubmodelElementItemPattern + "/attachment",
		"PUT " + SubmodelResourcePattern, "PUT " + SubmodelResourcePattern + "/$signed", "DELETE " + SubmodelResourcePattern + "/$signed",
		"PUT " + SubmodelElementItemPattern, "PATCH " + SubmodelElementItemPattern,
		"PATCH " + SubmodelResourcePattern, "PATCH " + SubmodelResourcePattern + "/$signed", "PUT " + SubmodelElementItemPattern + "/attachment",
		"PATCH " + SubmodelRootValuePattern, "PATCH " + SubmodelMetadataPattern, "PATCH " + SubmodelElementItemPattern + "/$value", "PATCH " + SubmodelElementItemPattern + "/$metadata":
		return true
	default:
		return false
	}
}

// IsProtectedLinkedSubmodelWrite identifies the fixed mutations through a Shell.
func IsProtectedLinkedSubmodelWrite(method, pattern string) bool {
	switch method + " " + pattern {
	case "POST " + LinkedElementFullPattern, "POST " + LinkedElementReadPattern,
		"PATCH " + LinkedSubmodelPattern, "PATCH " + LinkedSubmodelValuePattern, "PATCH " + LinkedSubmodelMetadataPattern, "PATCH " + LinkedElementReadPattern + "/$value", "PATCH " + LinkedElementReadPattern + "/$metadata",
		"PUT " + LinkedElementReadPattern, "PATCH " + LinkedElementReadPattern,
		"PUT " + LinkedSubmodelPattern, "PUT " + LinkedElementAttachmentReadPattern,
		"DELETE " + LinkedSubmodelPattern, "DELETE " + LinkedElementReadPattern, "DELETE " + LinkedElementAttachmentReadPattern:
		return true
	default:
		return false
	}
}

// ProtectedInvokePatterns returns the two signed synchronous operations on one mount.
func ProtectedInvokePatterns(linked bool) []string {
	base := SubmodelElementItemPattern
	if linked {
		base = LinkedElementReadPattern
	}
	return []string{base + "/invoke", base + "/invoke/$value"}
}

// IsProtectedInvoke identifies an addressed synchronous execution route.
func IsProtectedInvoke(pattern string, linked bool) bool {
	items := ProtectedInvokePatterns(linked)
	return pattern == items[0] || pattern == items[1]
}

// ProtectedAsyncOperationPatterns returns the two submission and three result routes.
func ProtectedAsyncOperationPatterns(linked bool) (submit, poll []string) {
	base := SubmodelElementItemPattern
	if linked {
		base = LinkedElementReadPattern
	}
	return []string{base + "/invoke-async", base + "/invoke-async/$value"},
		[]string{base + "/operation-status/{handleId}", base + "/operation-results/{handleId}", base + "/operation-results/{handleId}/$value"}
}

// IsProtectedAsyncOperation identifies the supported synchronous job controls.
func IsProtectedAsyncOperation(method, pattern string, linked bool) bool {
	submit, poll := ProtectedAsyncOperationPatterns(linked)
	switch method {
	case http.MethodPost:
		return slices.Contains(submit, pattern)
	case http.MethodGet:
		return slices.Contains(poll, pattern)
	default:
		return false
	}
}

// LinkedElementAttachmentReadPattern identifies an addressed attachment through its enclosing Shell.
const LinkedElementAttachmentReadPattern = LinkedElementReadPattern + "/attachment"

// LinkedSubmodelReadPatterns lists the installed Shell-linked payload reads.
func LinkedSubmodelReadPatterns() []string {
	return []string{
		LinkedSubmodelReferencePattern, LinkedSubmodelMetadataPattern, LinkedSubmodelPathsPattern, LinkedSubmodelValuePattern, LinkedSubmodelPattern,
		LinkedElementMetadataPattern, LinkedElementReferencePattern, LinkedElementPathsPattern, LinkedElementFullPattern, LinkedElementValuePattern,
		LinkedElementReadPattern, LinkedElementReadPattern + "/$metadata", LinkedElementReadPattern + "/$value",
		LinkedElementReadPattern + "/$reference", LinkedElementReadPattern + "/$path", LinkedElementAttachmentReadPattern,
	}
}

// IsLinkedSubmodelRead identifies the protected Shell-linked representations.
func IsLinkedSubmodelRead(pattern string) bool {
	return slices.Contains(LinkedSubmodelReadPatterns(), pattern)
}

// ShellAssetInformationPattern is the direct AssetInformation representation.
const ShellAssetInformationPattern = "/shells/{aasIdentifier}/asset-information"

// ShellThumbnailPattern is the direct download of the Shell's default thumbnail.
const ShellThumbnailPattern = ShellAssetInformationPattern + "/thumbnail"

// ShellReferencePagePattern is the direct list of Shell-owned Submodel references.
const ShellReferencePagePattern = "/shells/{aasIdentifier}/submodel-refs"

// ShellSubmodelReferencePattern addresses a Submodel reference owned by a Shell.
const ShellSubmodelReferencePattern = ShellReferencePagePattern + "/{submodelIdentifier}"

// AssetIDLookupPattern is the encoded SpecificAssetID search in Basic Discovery.
const AssetIDLookupPattern = "/lookup/shells"

// AssetLinkEntryPattern addresses the SpecificAssetIDs of one Discovery entry.
const AssetLinkEntryPattern = "/lookup/shells/{aasIdentifier}"

// AssetLinkLookupPattern is the read-semantic Basic Discovery lookup.
const AssetLinkLookupPattern = "/lookup/shellsByAssetLink"

// ShellDescriptorCollection is the registry collection of top-level Shell descriptors.
const ShellDescriptorCollection = "/shell-descriptors"

// ShellDescriptorPattern identifies the addressed AAS Registry read.
const ShellDescriptorPattern = "/shell-descriptors/{aasIdentifier}"

// EmbeddedSubmodelDescriptorCollection lists the Submodel Descriptors under one Shell Descriptor.
const EmbeddedSubmodelDescriptorCollection = "/shell-descriptors/{aasIdentifier}/submodel-descriptors"

// EmbeddedSubmodelDescriptorPattern addresses a Submodel Descriptor under one Shell Descriptor.
const EmbeddedSubmodelDescriptorPattern = "/shell-descriptors/{aasIdentifier}/submodel-descriptors/{submodelIdentifier}"

// SubmodelDescriptorPattern identifies the global descriptor point read in both registry services.
const SubmodelDescriptorPattern = "/submodel-descriptors/{submodelIdentifier}"

// ShellDescriptorQueryPattern identifies the AAS Registry query on top-level Shell descriptors.
const ShellDescriptorQueryPattern = "/query/shell-descriptors"

// SubmodelDescriptorQueryPattern identifies the global Registry query.
const SubmodelDescriptorQueryPattern = "/query/submodel-descriptors"

// ConceptDescriptionPattern identifies a Concept Description Repository point read.
const ConceptDescriptionPattern = "/concept-descriptions/{cdIdentifier}"

// ConceptDescriptionRecentChangesPattern identifies the Concept Description recent-changes projection.
const ConceptDescriptionRecentChangesPattern = "/concept-descriptions/$recent-changes"

// ConceptDescriptionQueryPattern identifies the Concept Description Repository query.
const ConceptDescriptionQueryPattern = "/query/concept-descriptions"

// IsProtectedShellRead identifies direct Shell representations backed by fixed scoped reads.
func IsProtectedShellRead(pattern string) bool {
	return pattern == ShellResourcePattern || pattern == ShellReferencePattern || pattern == ShellAssetInformationPattern ||
		pattern == ShellReferencePagePattern || pattern == ShellThumbnailPattern
}

// ShellRecentChangesPattern identifies the ABAC-only Shell recent changes projection.
const ShellRecentChangesPattern = "/shells/$recent-changes"

// SubmodelHistoryPattern identifies an addressed historical read.
const SubmodelHistoryPattern = "/submodels/{submodelIdentifier}/$history"

// SubmodelRecentChangesPattern identifies the ABAC-only recent changes projection.
const SubmodelRecentChangesPattern = "/submodels/$recent-changes"

// IsProtectedSubmodelRead identifies GET routes served by the scoped reader.
func IsProtectedSubmodelRead(pattern string) bool {
	return IsProtectedSubmodelRoot(pattern) || IsProtectedElementRead(ElementReadPattern, pattern)
}

// IsProtectedSubmodelSigned identifies the ABAC-only signed Submodel reads.
func IsProtectedSubmodelSigned(pattern string) bool {
	return pattern == "/submodels/{submodelIdentifier}/$signed" || pattern == SubmodelRootValuePattern+"/$signed"
}

// IsProtectedSubmodelRoot identifies addressed Submodel representations requiring root access.
func IsProtectedSubmodelRoot(pattern string) bool {
	return pattern == "/submodels/{submodelIdentifier}" || pattern == SubmodelRootValuePattern ||
		pattern == SubmodelReferencePattern || pattern == SubmodelMetadataPattern ||
		pattern == SubmodelRootPathPattern || pattern == SubmodelElementPathPagePattern || pattern == SubmodelElementReferencePagePattern ||
		pattern == SubmodelElementMetadataPagePattern || pattern == SubmodelElementFullPagePattern || pattern == SubmodelElementValuePagePattern
}

// IsProtectedSubmodelPage identifies the collection GETs that select visible members in PostgreSQL.
func IsProtectedSubmodelPage(pattern string) bool {
	return slices.Contains(ProtectedSubmodelPages(), pattern)
}

// ProtectedSubmodelPages lists the installed collection representations.
func ProtectedSubmodelPages() []string {
	return []string{"/submodels", "/submodels/$reference", "/submodels/$metadata", "/submodels/$value", "/submodels/$path"}
}

// IsProtectedElementRead checks an exact addressed route, including its representation suffix.
func IsProtectedElementRead(base, path string) bool {
	return path == base || path == base+"/$metadata" || path == base+"/$value" || path == base+"/$reference" || path == base+"/$path" || path == base+"/attachment"
}

// OperationFromContext returns the canonical operation attached by authorization middleware.
func OperationFromContext(ctx context.Context) (RequestOperation, bool) {
	op, ok := ctx.Value(requestOperationKey{}).(RequestOperation)
	return op, ok
}

// ContextWithAuthorizationDecision stores an evaluated ABAC decision in ctx.
//
// The helper is used after authorization has already been evaluated, typically
// by ABACMiddleware. Downstream middleware can then read the decision with
// AuthorizationDecisionFromContext and copy the result or matched rule id into
// audit metadata. The helper does not evaluate policies and does not grant
// access by itself.
//
// Parameters:
//   - ctx: Non-nil context to extend with decision metadata.
//   - decision: Evaluated authorization result to make available downstream.
//
// Returns:
//   - context.Context: Context containing the authorization decision.
func ContextWithAuthorizationDecision(ctx context.Context, decision AuthorizationDecision) context.Context {
	return context.WithValue(ctx, authorizationDecisionKey, decision)
}

// AuthorizationDecisionFromContext returns an evaluated ABAC decision from ctx.
//
// The boolean return value is false when ctx is nil or no decision was stored
// with ContextWithAuthorizationDecision. Callers should treat that case as
// "decision unavailable" and must not infer an allow or deny result from it.
// History audit enrichment uses this helper to copy available authorization
// metadata into audit rows without coupling history storage to the ABAC engine.
//
// Parameters:
//   - ctx: Context that may contain an evaluated authorization decision.
//
// Returns:
//   - AuthorizationDecision: Stored decision metadata, or the zero value when
//     unavailable.
//   - bool: True when decision metadata was present in ctx.
func AuthorizationDecisionFromContext(ctx context.Context) (AuthorizationDecision, bool) {
	if ctx == nil {
		return AuthorizationDecision{}, false
	}
	decision, ok := ctx.Value(authorizationDecisionKey).(AuthorizationDecision)
	return decision, ok
}

// GetQueryFilter extracts a *QueryFilter from the provided context.
// It returns nil if no QueryFilter is stored under the filterKey.
//
// This helper can be used from any point in the codebase where the
// QueryFilter is needed. The returned filter may still require additional
// processing (e.g., building the actual AASQL expression) depending on the
// specific component using it.
func GetQueryFilter(ctx context.Context) *QueryFilter {
	if v := ctx.Value(filterKey); v != nil {
		if f, ok := v.(*QueryFilter); ok {
			return f
		}
	}
	return nil
}

// ContextWithoutQueryFilter preserves request cancellation and identity while
// suppressing query projection for an internal state read. Callers must perform
// authorization separately; the returned context must never be used for an
// authorization decision or API response construction.
func ContextWithoutQueryFilter(ctx context.Context) context.Context {
	return context.WithValue(ctx, filterKey, (*QueryFilter)(nil))
}

// ShouldEnforceFormula determines whether formula-based query constraints must
// run for the current request context.
//
// Returns false when no QueryFilter is available.
// Returns an error when configuration is missing from context while ABAC
// enforcement decision is required, or when an inconsistent QueryFilter is
// detected (Formula is set but FormulasByRight is empty).
func ShouldEnforceFormula(ctx context.Context) (bool, error) {
	cfg, ok := common.ConfigFromContext(ctx)
	if !ok {
		// return true to be safe in case of misconfiguration, but also return an error to allow proper logging and debugging
		return true, errors.New("configuration not found in context")
	}
	queryFilter := GetQueryFilter(ctx)

	// security has no further constraints
	if queryFilter == nil {
		return false, nil
	}

	if queryFilter.Formula != nil && len(queryFilter.FormulasByRight) == 0 {
		return true, errors.New("inconsistent QueryFilter: Formula is set but FormulasByRight is empty")
	}

	if len(queryFilter.FormulasByRight) > 0 {
		return true, nil
	}

	if !cfg.ABAC.Enabled {
		return false, nil
	}

	return len(queryFilter.FormulasByRight) > 0, nil
}

// HasUnrestrictedFormulaForRight returns true when the right-scoped formula in
// context is a boolean true literal.
func HasUnrestrictedFormulaForRight(ctx context.Context, right grammar.RightsEnum) bool {
	qf := GetQueryFilter(ctx)
	if qf == nil || qf.FormulasByRight == nil {
		return false
	}

	expr, ok := qf.FormulasByRight[right]
	if !ok || expr.Boolean == nil {
		return false
	}

	return *expr.Boolean
}

// SelectFormulaForRight selects the active QueryFilter.Formula for the requested right.
func SelectFormulaForRight(ctx context.Context, right grammar.RightsEnum) context.Context {
	existing := GetQueryFilter(ctx)
	if existing == nil {
		return context.WithValue(ctx, selectedFormulaRightKey, right)
	}

	qf, cloneErr := CloneQueryFilter(existing)
	if cloneErr != nil {
		slog.ErrorContext(ctx, "query filter clone failed", "error.code", "AUTH-SELECTQF-CLONEERR", "error", cloneErr)
		return context.WithValue(WithQueryFilter(ctx, failClosedQueryFilter(right)), selectedFormulaRightKey, right)
	}
	if qf == nil {
		return context.WithValue(WithQueryFilter(ctx, failClosedQueryFilter(right)), selectedFormulaRightKey, right)
	}

	if qf.FormulasByRight == nil {
		qf.FormulasByRight = make(map[grammar.RightsEnum]grammar.LogicalExpression)
		fallback := boolExpression(false)
		qf.FormulasByRight[right] = fallback
		qf.Formula = &fallback
		return context.WithValue(WithQueryFilter(ctx, qf), selectedFormulaRightKey, right)
	}

	if selected, ok := qf.FormulasByRight[right]; ok {
		qf.Formula = &selected
		return context.WithValue(WithQueryFilter(ctx, qf), selectedFormulaRightKey, right)
	}

	fallback := boolExpression(false)
	qf.FormulasByRight[right] = fallback
	qf.Formula = &fallback
	return context.WithValue(WithQueryFilter(ctx, qf), selectedFormulaRightKey, right)
}

// SelectedFormulaRight returns the right selected for an upsert formula.
func SelectedFormulaRight(ctx context.Context) (grammar.RightsEnum, bool) {
	if ctx == nil {
		return "", false
	}
	right, ok := ctx.Value(selectedFormulaRightKey).(grammar.RightsEnum)
	return right, ok
}

// MergeQueryFilter combines an existing QueryFilter with a user query.
// It guards nils and merges conditions and filter fragments using logical AND.
func MergeQueryFilter(ctx context.Context, query grammar.Query) context.Context {
	existing := GetQueryFilter(ctx)
	qf := &QueryFilter{}
	if existing != nil {
		cloned, err := CloneQueryFilter(existing)
		if err != nil {
			slog.ErrorContext(ctx, "query filter clone failed", "error.code", "SMREPO-MERGEQF-CLONEERR", "error", err)
			return WithQueryFilter(ctx, failClosedQueryFilter(grammar.RightsEnumREAD))
		}
		if cloned != nil {
			qf = cloned
		}
	}

	resolver := func(grammar.AttributeValue) any { return nil }
	opts := grammar.DefaultSimplifyOptions()
	if cfg, ok := common.ConfigFromContext(ctx); ok {
		opts.EnableImplicitCasts = cfg.General.EnableImplicitCasts
	}

	if query.Condition != nil {
		if qf.FormulasByRight == nil {
			qf.FormulasByRight = make(map[grammar.RightsEnum]grammar.LogicalExpression)
		}
		if qf.Formula != nil {
			combinedQuery := grammar.LogicalExpression{And: []grammar.LogicalExpression{*qf.Formula, *query.Condition}}
			combinedQuery, _ = combinedQuery.SimplifyForBackendFilterWithOptions(resolver, opts)
			qf.FormulasByRight[grammar.RightsEnumREAD] = combinedQuery
			qf.Formula = &combinedQuery
		} else {
			simplifiedQuery, _ := query.Condition.SimplifyForBackendFilterWithOptions(resolver, opts)
			qf.FormulasByRight[grammar.RightsEnumREAD] = simplifiedQuery
			qf.Formula = &simplifiedQuery
		}
	}

	for _, filterCond := range query.FilterConditions {
		if filterCond.Fragment == nil || filterCond.Condition == nil {
			continue
		}
		if qf.Filters == nil {
			qf.Filters = make(FragmentFilters)
		}
		matchMode := filterCond.Match != nil && *filterCond.Match
		simplifiedQuery, _ := filterCond.Condition.SimplifyForBackendFilterWithOptions(resolver, opts)
		requestPredicate := NewFragmentFilterPredicate(simplifiedQuery, matchMode)
		if existing, ok := qf.Filters[*filterCond.Fragment]; ok {
			qf.Filters[*filterCond.Fragment] = AndFragmentFilterPredicates(existing, requestPredicate)
		} else {
			qf.Filters[*filterCond.Fragment] = requestPredicate
		}
	}

	return WithQueryFilter(ctx, qf)
}

// SelectPutFormulaByExistence selects the active QueryFilter.Formula based on
// PUT upsert semantics:
//   - dataExists=true  -> UPDATE formula
//   - dataExists=false -> CREATE formula
//
// If the requested right-specific formula is unavailable, Formula is set to a
// constant false expression.
func SelectPutFormulaByExistence(ctx context.Context, dataExists bool) context.Context {
	right := grammar.RightsEnumCREATE
	if dataExists {
		right = grammar.RightsEnumUPDATE
	}
	return SelectFormulaForRight(ctx, right)
}

func failClosedQueryFilter(rights ...grammar.RightsEnum) *QueryFilter {
	fallback := boolExpression(false)
	qf := &QueryFilter{Formula: &fallback}
	if len(rights) == 0 {
		return qf
	}

	qf.FormulasByRight = make(map[grammar.RightsEnum]grammar.LogicalExpression, len(rights))
	for _, right := range rights {
		qf.FormulasByRight[right] = fallback
	}
	return qf
}
