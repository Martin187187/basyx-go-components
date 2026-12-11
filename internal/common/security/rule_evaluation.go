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
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

type ruleEvaluation struct {
	resolve     grammar.AttributeResolver
	options     grammar.SimplifyOptions
	omitFilters bool
}

func (r materializedRule) eligible(rights []grammar.RightsEnum, claims Claims) bool {
	if r.acl.ACCESS == grammar.ACLACCESSDISABLED {
		return false
	}
	for _, right := range rights {
		if ruleAllowsRight(r.acl.RIGHTS, right) {
			return attributesSatisfiedAll(r.attrs, claims)
		}
	}
	return false
}

func combineRuleAndObjectFormula(rule, object *grammar.LogicalExpression) *grammar.LogicalExpression {
	if rule == nil {
		return object
	}
	if object == nil {
		return rule
	}
	return &grammar.LogicalExpression{And: []grammar.LogicalExpression{*rule, *object}}
}

func (e ruleEvaluation) grant(rule materializedRule, formula *grammar.LogicalExpression, coverage []semanticObjectCoverage) (CompiledGrantAlternative, bool) {
	predicate, decision := formula.SimplifyForBackendFilterWithOptions(e.resolve, e.options)
	if decision == grammar.SimplifyFalse || decision == grammar.SimplifyIndeterminate {
		return CompiledGrantAlternative{}, false
	}
	return CompiledGrantAlternative{
		ruleID:    rule.id,
		rights:    rule.acl.RIGHTS,
		formula:   predicate,
		filters:   simplifyRuleFragmentFilters(rule.filterList, e.resolve, e.options, e.omitFilters),
		coverages: coverage,
	}, true
}

type matchedGrants struct {
	alternatives []CompiledGrantAlternative
	byRight      map[grammar.RightsEnum][]grammar.LogicalExpression
}

func (g *matchedGrants) add(grant CompiledGrantAlternative, requested, allowed []grammar.RightsEnum) {
	g.alternatives = append(g.alternatives, grant)
	for _, right := range requested {
		if ruleAllowsRight(allowed, right) {
			g.byRight[right] = append(g.byRight[right], grant.formula)
		}
	}
}

func (e ruleEvaluation) decision(policyID string, rights []grammar.RightsEnum, grants matchedGrants, startPath string) AuthorizationEvaluation {
	if len(grants.alternatives) == 0 {
		return AuthorizationEvaluation{Reason: DecisionNoMatch}
	}
	formulas := make([]grammar.LogicalExpression, 0, len(grants.alternatives))
	fragments := make(map[grammar.FragmentStringPattern]struct{})
	var ids []string
	for _, grant := range grants.alternatives {
		formulas = append(formulas, grant.formula)
		if grant.ruleID != "" {
			ids = append(ids, grant.ruleID)
		}
		for fragment := range grant.filters {
			fragments[fragment] = struct{}{}
		}
	}
	union := grammar.LogicalExpression{Or: formulas}
	predicate, decision := union.SimplifyForBackendFilterWithOptions(e.resolve, e.options)
	if decision == grammar.SimplifyFalse || decision == grammar.SimplifyIndeterminate {
		return AuthorizationEvaluation{Reason: DecisionNoMatch}
	}
	filter := &QueryFilter{FormulasByRight: make(map[grammar.RightsEnum]grammar.LogicalExpression, len(rights))}
	if decision != grammar.SimplifyTrue {
		filter.Formula = &predicate
	}
	filter.Filters = mergeMatchedFilters(grants.alternatives, rights, fragments, startPath)
	for _, right := range rights {
		filter.FormulasByRight[right] = e.formulaForRight(grants.byRight[right])
	}
	return AuthorizationEvaluation{
		Allowed:       true,
		Reason:        DecisionAllow,
		QueryFilter:   filter,
		PolicyID:      policyID,
		MatchedRuleID: strings.Join(ids, ","),
		alternatives:  grants.alternatives,
	}
}

func (e ruleEvaluation) formulaForRight(expressions []grammar.LogicalExpression) grammar.LogicalExpression {
	if len(expressions) == 0 {
		return boolExpression(false)
	}
	union := grammar.LogicalExpression{Or: expressions}
	predicate, decision := union.SimplifyForBackendFilterWithOptions(e.resolve, e.options)
	switch decision {
	case grammar.SimplifyFalse, grammar.SimplifyIndeterminate:
		return boolExpression(false)
	case grammar.SimplifyTrue:
		return boolExpression(true)
	default:
		return predicate
	}
}

func mergeMatchedFilters(grants []CompiledGrantAlternative, rights []grammar.RightsEnum, fragments map[grammar.FragmentStringPattern]struct{}, startPath string) FragmentFilters {
	if len(fragments) == 0 {
		return nil
	}
	rules := make([]QueryFilter, 0, len(grants))
	for i := range grants {
		rules = append(rules, QueryFilter{Formula: &grants[i].formula, Filters: grants[i].filters})
	}
	completeRead := len(rules) > 1 && len(rights) == 1 && rights[0] == grammar.RightsEnumREAD
	merged := mergeRuleFragmentFilters(rules, fragments, completeRead, startPath)
	if len(merged) == 0 {
		return nil
	}
	return merged
}
