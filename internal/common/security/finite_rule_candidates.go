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
	"net/http"
	"sync"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

// FiniteIdentifierRoutes records protected POST projections installed on this service.
type FiniteIdentifierRoutes struct{ paths sync.Map }

// RegisterIdentifierAdmission records a mounted projection eligible for indexed route evaluation.
func (r *FiniteIdentifierRoutes) RegisterIdentifierAdmission(route string) {
	switch route {
	case "/query/shells", "/query/submodels", ShellDescriptorQueryPattern, SubmodelDescriptorQueryPattern, ConceptDescriptionQueryPattern:
		r.paths.Store(route, struct{}{})
	}
}

// HasIdentifierAdmission reports whether a particular projection is installed.
func (r *FiniteIdentifierRoutes) HasIdentifierAdmission(route string) bool {
	_, found := r.paths.Load(route)
	return found
}

func indexedIdentifierRequest(mounted func(string) bool, method, base, policyPath, routePath string) bool {
	if mounted == nil || method != http.MethodPost || policyPath != routePath {
		return false
	}
	relative := stripBasePath(base, routePath)
	return routePath == joinBasePath(base, relative) && mounted(relative)
}

type finiteRuleIndex struct {
	once     sync.Once
	subjects map[string][]int
	other    []int
}

func (idx *finiteRuleIndex) build(rules []materializedRule) {
	idx.subjects = make(map[string][]int)
	for i := range rules {
		subject, ok := requiredRuleSubject(rules[i].lexpr)
		if ok {
			idx.subjects[subject] = append(idx.subjects[subject], i)
		} else {
			idx.other = append(idx.other, i)
		}
	}
}

func requiredRuleSubject(formula *grammar.LogicalExpression) (string, bool) {
	if formula == nil {
		return "", false
	}
	for i := range formula.And {
		if sub, ok := requiredRuleSubject(&formula.And[i]); ok {
			return sub, true
		}
	}
	if len(formula.Eq) != 2 {
		return "", false
	}
	if s, ok := literalSubject(formula.Eq[0], formula.Eq[1]); ok {
		return s, true
	}
	return literalSubject(formula.Eq[1], formula.Eq[0])
}

func literalSubject(attribute, literal grammar.Value) (string, bool) {
	if attribute.Attribute == nil || literal.StrVal == nil {
		return "", false
	}
	switch fields := attribute.Attribute.(type) {
	case map[string]string:
		if len(fields) == 1 && fields["CLAIM"] == "sub" {
			return string(*literal.StrVal), true
		}
	case map[string]any:
		if len(fields) == 1 && fields["CLAIM"] == "sub" {
			return string(*literal.StrVal), true
		}
	}
	return "", false
}

func (idx *finiteRuleIndex) candidates(rules []materializedRule, claims Claims) []materializedRule {
	sub, ok := claims["sub"].(string)
	if !ok {
		return rules
	}
	idx.once.Do(func() { idx.build(rules) })
	subjects, other := idx.subjects[sub], idx.other
	count := len(subjects) + len(other)
	switch {
	case count == len(rules):
		return rules
	case count == 0:
		return nil
	case count == 1 && len(subjects) == 1:
		return rules[subjects[0] : subjects[0]+1]
	case count == 1:
		return rules[other[0] : other[0]+1]
	}
	selected := make([]materializedRule, 0, count)
	for len(subjects) > 0 && len(other) > 0 {
		if subjects[0] < other[0] {
			selected = append(selected, rules[subjects[0]])
			subjects = subjects[1:]
		} else {
			selected = append(selected, rules[other[0]])
			other = other[1:]
		}
	}
	for _, i := range subjects {
		selected = append(selected, rules[i])
	}
	for _, i := range other {
		selected = append(selected, rules[i])
	}
	return selected
}
