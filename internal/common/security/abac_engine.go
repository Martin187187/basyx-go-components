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
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/builder"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	api "github.com/go-chi/chi/v5"
	jsoniter "github.com/json-iterator/go"
)

// AccessModel is an evaluated, in-memory representation of the Access Rule Model
// (ARM) used by the ABAC engine. It holds the generated schema and provides
// evaluation helpers.
type AccessModel struct {
	finiteRules       finiteRuleIndex
	gen               grammar.AccessRuleModelSchemaJSON
	apiRouter         *api.Mux
	rules             []materializedRule
	semanticReadRules map[SemanticResourceKind][]compiledSemanticReadRule
	basePath          string
	policyID          string
}

type materializedRule struct {
	id         string
	acl        grammar.ACL
	attrs      []grammar.AttributeItem
	objs       []grammar.ObjectItem
	routes     compiledRuleObjects
	lexpr      *grammar.LogicalExpression
	filterList []grammar.AccessPermissionRuleFILTER
}

// PolicyID returns the deterministic identifier of the policy version used to
// compile this access model. File-only compatibility models may return an empty
// value.
func (m *AccessModel) PolicyID() string {
	if m == nil {
		return ""
	}
	return m.policyID
}

// WithPolicyID stores the durable policy identifier on a compiled access model.
//
// The method returns the receiver so callers can chain it while building
// repository-backed models.
func (m *AccessModel) WithPolicyID(policyID string) *AccessModel {
	if m == nil {
		return nil
	}
	m.policyID = policyID
	return m
}

// ActiveAccessModel returns m, so a fixed model is its own provider.
func (m *AccessModel) ActiveAccessModel() *AccessModel {
	return m
}

// ParseAccessModel parses a JSON (or YAML converted to JSON) payload that
// conforms to the Access Rule Model schema and returns a compiled AccessModel.
func ParseAccessModel(b []byte, apiRouter *api.Mux, basePath string) (*AccessModel, error) {
	var m grammar.AccessRuleModelSchemaJSON
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse access model: %w", err)
	}

	rules, err := materializeRules(m.AllAccessPermissionRules)
	if err != nil {
		return nil, fmt.Errorf("parse access model: %w", err)
	}

	model, err := compileAccessModel(&AccessModel{
		gen:       m,
		apiRouter: apiRouter,
		rules:     rules,
		basePath:  basePath,
	})
	if err != nil {
		return nil, fmt.Errorf("parse access model: %w", err)
	}
	return model, nil
}

// compileAccessModel validates and precompiles the routes of all rules and
// derives the semantic read rules. Every load path must use it, so stored
// policies are checked like configured ones.
func compileAccessModel(model *AccessModel) (*AccessModel, error) {
	if err := prepareRuleRoutes(model.rules, model.basePath); err != nil {
		return nil, err
	}
	model.semanticReadRules = buildSemanticReadRules(model.rules, model.basePath)
	return model, nil
}

// BasePath returns the access-model context path used to match IDENTIFIABLE routes.
func (m *AccessModel) BasePath() string {
	if m == nil {
		return ""
	}
	return m.basePath
}

// QueryFilter captures optional, fine-grained restrictions produced by a rule
// even when ACCESS=ALLOW. Controllers can use it to restrict rows, constrain
// mutations, or redact fields. The Discovery Service currently does not require
// a concrete filter structure; extend this struct when needed.
type QueryFilter struct {
	Formula         *grammar.LogicalExpression                       `json:"Formula,omitempty" yaml:"Formula,omitempty" mapstructure:"Formula,omitempty"`
	FormulasByRight map[grammar.RightsEnum]grammar.LogicalExpression `json:"FormulasByRight,omitempty" yaml:"FormulasByRight,omitempty" mapstructure:"FormulasByRight,omitempty"`
	Filters         FragmentFilters                                  `json:"Filters,omitempty" yaml:"Filters,omitempty" mapstructure:"Filters,omitempty"`
}

// DecisionCode represents the result of an authorization check.
// It is serialized as a JSON string for consistent use in controller
// responses and API payloads.
type DecisionCode string

const (
	// DecisionAllow indicates that the authorization check succeeded
	// and the requested action is permitted.
	DecisionAllow DecisionCode = "ALLOW"

	// DecisionNoMatch indicates that no matching rule or policy was found
	// for the authorization check, resulting in a neutral or deny outcome.
	DecisionNoMatch DecisionCode = "NO_MATCH"

	// DecisionRouteNotFound indicates the requested method/path does not match
	// any registered route and should be handled by the router (e.g., 404).
	DecisionRouteNotFound DecisionCode = "ROUTE_NOT_FOUND"
)

// AuthorizationEvaluation records the detailed outcome of an ABAC evaluation.
//
// ABACMiddleware uses this richer result to pass allow metadata to audit
// middleware while preserving the older AuthorizeWithFilter return contract for
// callers that only need access and query-filter decisions.
type AuthorizationEvaluation struct {
	// Allowed is true when the request is permitted by at least one allow rule.
	Allowed bool

	// Reason describes the authorization result, including deny/pass-through cases.
	Reason DecisionCode

	// QueryFilter contains optional backend filter constraints for allowed requests.
	QueryFilter *QueryFilter

	// PolicyID identifies the active policy version that produced the decision.
	PolicyID string

	// MatchedRuleID contains deterministic IDs for matched allow rules.
	//
	// Multiple IDs are comma-separated in configured rule order. The field is
	// empty when no allow rule matched or rule metadata is unavailable.
	MatchedRuleID string

	alternatives []CompiledGrantAlternative
}

// AuthorizeWithFilter evaluates the request against the model rules in order.
// It returns whether access is allowed, a human-readable reason, and an optional
// QueryFilter for controllers to enforce.
//
// Deprecated: Use AuthorizeWithFilterWithOptions and grammar.DefaultSimplifyOptions
// to obtain the same decision with policy and matched-rule attribution.
func (m *AccessModel) AuthorizeWithFilter(in EvalInput) (bool, DecisionCode, *QueryFilter) {
	result := m.AuthorizeWithFilterWithOptions(in, grammar.DefaultSimplifyOptions())
	return result.Allowed, result.Reason, result.QueryFilter
}

// AuthorizeWithFilterWithOptions evaluates the request and returns audit-friendly metadata.
//
// The evaluation semantics are identical to AuthorizeWithFilter, but callers can
// control backend simplification behavior, for example implicit casts. In
// addition to the allow decision and optional query filter, the returned value
// contains the deterministic matched rule identifiers used by history audit
// enrichment.
//
// Parameters:
//   - in: Request method, path, and claims used by the ABAC evaluator.
//   - opts: Simplification options for backend filter generation.
//
// Returns:
//   - AuthorizationEvaluation: Access decision, decision reason, optional query
//     filter, and comma-separated matched allow rule IDs.
//
// Example:
//
//	opts := grammar.DefaultSimplifyOptions()
//	opts.EnableImplicitCasts = true
//	result := model.AuthorizeWithFilterWithOptions(input, opts)
//	if result.Allowed {
//		ctx = ContextWithAuthorizationDecision(ctx, AuthorizationDecision{
//			Result:        string(DecisionAllow),
//			MatchedRuleID: result.MatchedRuleID,
//		})
//	}
func (m *AccessModel) AuthorizeWithFilterWithOptions(in EvalInput, opts grammar.SimplifyOptions) AuthorizationEvaluation {
	rightAlternatives, mapped, routeFound := m.mapMethodAndPathToRights(in)
	if !routeFound {
		return AuthorizationEvaluation{Reason: DecisionRouteNotFound}
	}
	if !mapped {
		return AuthorizationEvaluation{Reason: DecisionNoMatch}
	}
	globals := globalAttributesForEvaluation(in.Globals, in.Claims, time.Now())
	evaluation := ruleEvaluation{
		resolve: func(attribute grammar.AttributeValue) any {
			return resolveAttributeValue(attribute, in.Claims, globals)
		},
		options:     opts,
		omitFilters: in.omitResponseFilters || operationOmitsResponseFilters(in.Method, m.basePath, routePath(in)),
	}
	rights := collectRelevantRights(rightAlternatives)
	resource := superpathFormulaResource(in, m.basePath)
	grants := matchedGrants{byRight: make(map[grammar.RightsEnum][]grammar.LogicalExpression, len(rights))}
	rules := m.rules
	if in.indexIdentifierRules {
		rules = m.finiteRules.candidates(rules, in.Claims)
	}
	for _, rule := range rules {
		if !rule.eligible(rights, in.Claims) {
			continue
		}
		match := rule.routes.match(in.Path, m.basePath, in.objectContext)
		if !match.access {
			continue
		}
		formula := combineRuleAndObjectFormula(rule.lexpr, match.le)
		if formula == nil {
			return AuthorizationEvaluation{Reason: DecisionNoMatch}
		}
		grant, allowed := evaluation.grant(rule, formula, match.coverages)
		if allowed && superpathGrantSupported(grant.formula, grant.filters, resource) {
			grants.add(grant, rights, rule.acl.RIGHTS)
		}
	}
	var startPath string
	if len(grants.alternatives) > 1 && len(rights) == 1 && rights[0] == grammar.RightsEnumREAD {
		startPath = readElementStartPath(in.Path, m.basePath)
	}
	return evaluation.decision(m.policyID, rights, grants, startPath)
}

func collectRelevantRights(alternatives [][]grammar.RightsEnum) []grammar.RightsEnum {
	seen := make(map[grammar.RightsEnum]struct{})
	rights := make([]grammar.RightsEnum, 0)
	for _, alternative := range alternatives {
		for _, right := range alternative {
			if _, ok := seen[right]; ok {
				continue
			}
			seen[right] = struct{}{}
			rights = append(rights, right)
		}
	}
	return rights
}

func ruleAllowsRight(ruleRights []grammar.RightsEnum, right grammar.RightsEnum) bool {
	for _, ruleRight := range ruleRights {
		if ruleRight == grammar.RightsEnumALL || ruleRight == right {
			return true
		}
	}
	return false
}

func boolExpression(v bool) grammar.LogicalExpression {
	return grammar.LogicalExpression{
		Boolean: &v,
	}
}

type fragmentShapeGroup struct {
	fragment  grammar.FragmentStringPattern
	fragments []grammar.FragmentStringPattern
}

func readElementStartPath(route, base string) string {
	if i := strings.LastIndexByte(route, '/'); i >= 0 {
		if _, ok := semanticRepresentation(route[i+1:]); ok {
			route = route[:i]
		}
	}
	scope, _ := parseMountedSemanticSubmodelRoute(route, base)
	return scope.submodelElementPath
}

func mergeRuleFragmentFilters(
	ruleExprs []QueryFilter,
	allFragments map[grammar.FragmentStringPattern]struct{},
	completeRead bool,
	startPath string,
) FragmentFilters {
	combined := make(FragmentFilters)
	groups := groupFragmentsByShape(allFragments, completeRead)
	rulesByFragment := make(map[grammar.FragmentStringPattern][]int, len(allFragments))
	for i, rule := range ruleExprs {
		for fragment := range rule.Filters {
			rulesByFragment[fragment] = append(rulesByFragment[fragment], i)
		}
	}
	for _, target := range groups {
		candidates := groups
		if !completeRead {
			candidates = []fragmentShapeGroup{target}
		}
		var sources []readFragmentSource
		for _, candidate := range candidates {
			sources = append(sources, fragmentSourcesForTarget(candidate, target, completeRead, startPath)...)
		}
		predicate := combineFragmentGrants(ruleExprs, rulesByFragment, sources)
		if unrestricted, constant := predicate.globalBooleanValue(); constant && unrestricted {
			continue
		}
		combined[target.fragment] = predicate
	}
	return combined
}

type readFragmentSource struct {
	fragment      grammar.FragmentStringPattern
	ancestorStart *string
}

func combineFragmentGrants(rules []QueryFilter, rulesByFragment map[grammar.FragmentStringPattern][]int, sources []readFragmentSource) FragmentFilterPredicate {
	conditions := make([][]FragmentFilterPredicate, len(rules))
	for i, rule := range rules {
		conditions[i] = []FragmentFilterPredicate{newGlobalFragmentFilterPredicate(*rule.Formula)}
	}
	for _, source := range sources {
		for _, i := range rulesByFragment[source.fragment] {
			scoped := scopeFragmentFilterPredicate(rules[i].Filters[source.fragment], source.fragment)
			if source.ancestorStart != nil {
				scoped.ancestor = &ancestorFragmentScope{fragment: source.fragment, start: *source.ancestorStart}
			}
			conditions[i] = append(conditions[i], scoped)
		}
	}
	alternatives := make([]FragmentFilterPredicate, len(conditions))
	for i, parts := range conditions {
		alternatives[i] = AndFragmentFilterPredicates(parts...)
	}
	return OrFragmentFilterPredicates(alternatives...)
}

// IsSMEValueField reports whether a field shares the stored SME value projection.
func IsSMEValueField(field string) bool {
	return field == "value" || field == "valueType" || field == "language"
}

func readFragmentScopes(candidate, target grammar.FragmentStringPattern, completeRead bool, startPath string) (bool, *string) {
	if !completeRead || !fragmentRootsEqual(candidate, target) {
		return candidate == target, nil
	}
	if fragmentRoot(candidate) == "$sme" {
		sourceField := submodelElementFragment(grammar.ModelStringPattern(candidate))
		targetField := submodelElementFragment(grammar.ModelStringPattern(target))
		switch {
		case sourceField == "":
			wholeTree := ""
			return true, &wholeTree
		case IsSMEValueField(sourceField):
			return IsSMEValueField(targetField), &startPath
		}
	}
	return fragmentCoversSemanticField(candidate, target), nil
}

func fragmentSourcesForTarget(candidate, target fragmentShapeGroup, completeRead bool, startPath string) []readFragmentSource {
	current, ancestorStart := readFragmentScopes(candidate.fragment, target.fragment, completeRead, startPath)
	var sources []readFragmentSource
	for _, fragment := range candidate.fragments {
		if current {
			sources = append(sources, readFragmentSource{fragment: fragment})
		}
		if ancestorStart != nil {
			sources = append(sources, readFragmentSource{fragment: fragment, ancestorStart: ancestorStart})
		}
	}
	return sources
}

func groupFragmentsByShape(fragments map[grammar.FragmentStringPattern]struct{}, completeRead bool) []fragmentShapeGroup {
	groupsByShape := make(map[string]*fragmentShapeGroup)
	for fragment := range fragments {
		shape := fragmentShapeKey(fragmentGroupTarget(fragment, completeRead))
		group, ok := groupsByShape[shape]
		if !ok {
			group = &fragmentShapeGroup{}
			groupsByShape[shape] = group
		}
		group.fragments = append(group.fragments, fragment)
	}

	shapes := make([]string, 0, len(groupsByShape))
	for shape := range groupsByShape {
		shapes = append(shapes, shape)
	}
	sort.Strings(shapes)

	groups := make([]fragmentShapeGroup, 0, len(shapes))
	for _, shape := range shapes {
		group := groupsByShape[shape]
		sort.Slice(group.fragments, func(i, j int) bool {
			iIndexes := indexedFragmentTokenCount(group.fragments[i])
			jIndexes := indexedFragmentTokenCount(group.fragments[j])
			if iIndexes != jIndexes {
				return iIndexes < jIndexes
			}
			return group.fragments[i] < group.fragments[j]
		})
		group.fragment = wildcardFragment(fragmentGroupTarget(group.fragments[0], completeRead))
		groups = append(groups, *group)
	}
	return groups
}

// Combined READ grants apply one structural predicate to each SME row. Its
// leaves retain the original path and index of every contributing rule.
func fragmentGroupTarget(fragment grammar.FragmentStringPattern, completeRead bool) grammar.FragmentStringPattern {
	if completeRead && fragmentRoot(fragment) == "$sme" && !strings.Contains(string(fragment), "#") {
		return "$sme"
	}
	return fragment
}

func indexedFragmentTokenCount(fragment grammar.FragmentStringPattern) int {
	count := 0
	for _, token := range builder.TokenizeField(string(fragment)) {
		array, isArray := token.(builder.ArrayToken)
		if isArray && array.Index >= 0 {
			count++
		}
	}
	return count
}

func fragmentShapeKey(fragment grammar.FragmentStringPattern) string {
	parts := []string{fragmentRoot(fragment)}
	for _, token := range builder.TokenizeField(string(fragment)) {
		kind := "simple"
		if _, isArray := token.(builder.ArrayToken); isArray {
			kind = "array"
		}
		parts = append(parts, fmt.Sprintf("|%s:%d:%s", kind, len(token.GetName()), token.GetName()))
	}
	return strings.Join(parts, "")
}

func wildcardFragment(fragment grammar.FragmentStringPattern) grammar.FragmentStringPattern {
	value := string(fragment)
	wildcard := make([]byte, 0, len(value))
	for len(value) > 0 {
		open := strings.IndexByte(value, '[')
		if open < 0 {
			wildcard = append(wildcard, value...)
			break
		}
		closeOffset := strings.IndexByte(value[open:], ']')
		if closeOffset < 0 {
			return fragment
		}
		wildcard = append(wildcard, value[:open]...)
		wildcard = append(wildcard, '[', ']')
		value = value[open+closeOffset+1:]
	}
	return grammar.FragmentStringPattern(string(wildcard))
}

// FilterPredicateEntriesFor returns all (fragment, predicate) pairs from
// q.Filters whose tokenized fragment path matches the tokenized `key`.
//
// A fragment matches when, for every token position i:
//   - token name matches (Token.GetName()), and
//   - token kind matches (ArrayToken vs SimpleToken).
//
// For ArrayToken positions, the array index is ignored. This means a wildcard
// key such as "...[]" matches entries like "...[0]", "...[1]", etc.
//
// Note: the returned slice order is not guaranteed (q.Filters is a map).
func (q *QueryFilter) FilterPredicateEntriesFor(key grammar.FragmentStringPattern) []FragmentFilterEntry {
	var out []FragmentFilterEntry
	keyTokens := builder.TokenizeField(string(key))

	for k, expr := range q.Filters {
		if !fragmentRootsEqual(k, key) {
			continue
		}
		kTokens := builder.TokenizeField(string(k))

		if len(kTokens) != len(keyTokens) {
			continue
		}

		matches := true
		for i := 0; i < len(kTokens); i++ {
			if kTokens[i].GetName() != keyTokens[i].GetName() {
				matches = false
				break
			}

			_, kIsArray := kTokens[i].(builder.ArrayToken)
			_, keyIsArray := keyTokens[i].(builder.ArrayToken)
			if kIsArray != keyIsArray {
				matches = false
				break
			}
			// If both are ArrayToken we intentionally ignore the ArrayToken.Index.
		}

		if matches {
			out = append(out, FragmentFilterEntry{
				Fragment:  k,
				Predicate: expr,
			})
		}
	}

	return out
}

func fragmentRootsEqual(first grammar.FragmentStringPattern, second grammar.FragmentStringPattern) bool {
	return fragmentRoot(first) == fragmentRoot(second)
}

func fragmentRoot(fragment grammar.FragmentStringPattern) string {
	fragmentString := string(fragment)
	fragmentSeparator := strings.IndexAny(fragmentString, ".[#")
	if fragmentSeparator < 0 {
		return fragmentString
	}
	return fragmentString[:fragmentSeparator]
}
