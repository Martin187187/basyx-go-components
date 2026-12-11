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
	"slices"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

type scopedFilteredRouteMapping struct {
	scope       string
	route       string
	filterField string
	hasWildcard bool
}

type descriptorRouteMapping = scopedFilteredRouteMapping
type identifiableRouteMapping = scopedFilteredRouteMapping

type referableRouteMapping struct {
	scope              string
	route              string
	useFilter          bool
	includeDescendants bool
}

var descriptorRouteMappings = []descriptorRouteMapping{
	{
		scope:       "$aasdesc",
		route:       "/shell-descriptors",
		filterField: "$aasdesc#id",
		hasWildcard: false,
	},
	{
		scope:       "$aasdesc",
		route:       "/shell-descriptors/%s",
		filterField: "$aasdesc#id",
		hasWildcard: true,
	},
	{
		scope:       "$aasdesc",
		route:       "/shell-descriptors/%s/submodel-descriptors",
		filterField: "$aasdesc#id",
		hasWildcard: true,
	},
	{
		scope:       "$aasdesc",
		route:       "/shell-descriptors/%s/submodel-descriptors/*",
		filterField: "$aasdesc#id",
		hasWildcard: true,
	},
	{
		scope:       "$smdesc",
		route:       "/submodel-descriptors",
		filterField: "$smdesc#id",
		hasWildcard: false,
	},
	{
		scope:       "$smdesc",
		route:       "/query/submodel-descriptors",
		filterField: "$smdesc#id",
		hasWildcard: false,
	},
	{
		scope:       "$smdesc",
		route:       "/submodel-descriptors/%s",
		filterField: "$smdesc#id",
		hasWildcard: true,
	},
	// bulk api
	{
		scope:       "$aasdesc",
		route:       "/bulk/shell-descriptors",
		filterField: "$aasdesc#id",
		hasWildcard: false,
	},
	{
		scope:       "$smdesc",
		route:       "/bulk/submodel-descriptors",
		filterField: "$smdesc#id",
		hasWildcard: false,
	},
}

var identifiableRouteMappings = []identifiableRouteMapping{
	// Submodel Repository collection/query endpoints use an additional filter
	// on $sm#id when a concrete IDENTIFIABLE is provided.
	{
		scope:       "$sm",
		route:       "/query/submodels",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels/$metadata",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels/$value",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels/$reference",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels/$path",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/submodels/$recent-changes",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/events",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	{
		scope:       "$sm",
		route:       "/.well-known/event-feed.json",
		filterField: "$sm#id",
		hasWildcard: false,
	}, {
		scope:       "$sm",
		route:       "/.well-known/event-feed/schemas/*",
		filterField: "$sm#id",
		hasWildcard: false,
	},
	// Covers all concrete submodel endpoints under /submodels/{submodelIdentifier}/...
	{
		scope:       "$sm",
		route:       "/submodels/%s",
		filterField: "$sm#id",
		hasWildcard: true,
	},
	{
		scope:       "$sm",
		route:       "/submodels/%s/**",
		filterField: "$sm#id",
		hasWildcard: true,
	},
	// AAS Environment Submodel superpaths require an explicit $sm object.
	{
		scope:       "$sm",
		route:       "/shells/*/submodels/%s",
		filterField: "$sm#id",
		hasWildcard: true,
	},
	{
		scope:       "$sm",
		route:       "/shells/*/submodels/%s/**",
		filterField: "$sm#id",
		hasWildcard: true,
	},
	// AAS Repository collection/query endpoints use an additional filter
	// on $aas#id when a concrete IDENTIFIABLE is provided.
	{
		scope:       "$aas",
		route:       "/query/shells",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	{
		scope:       "$aas",
		route:       "/shells",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	{
		scope:       "$aas",
		route:       "/shells/$reference",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	{
		scope:       "$aas",
		route:       "/shells/$recent-changes",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	{
		scope:       "$aas",
		route:       "/events",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	{
		scope:       "$aas",
		route:       "/.well-known/event-feed.json",
		filterField: "$aas#id",
		hasWildcard: false,
	}, {
		scope:       "$aas",
		route:       "/.well-known/event-feed/schemas/*",
		filterField: "$aas#id",
		hasWildcard: false,
	},
	// Concrete AAS endpoints deliberately exclude the nested Submodel API.
	{
		scope:       "$aas",
		route:       "/shells/%s",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/$reference",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/$history",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/$signed",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/asset-information",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/asset-information/thumbnail",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/submodel-refs",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$aas",
		route:       "/shells/%s/submodel-refs/*",
		filterField: "$aas#id",
		hasWildcard: true,
	},
	{
		scope:       "$cd",
		route:       "/query/concept-descriptions",
		filterField: "$cd#id",
		hasWildcard: false,
	},
	{
		scope:       "$cd",
		route:       "/concept-descriptions",
		filterField: "$cd#id",
		hasWildcard: false,
	},
	{
		scope:       "$cd",
		route:       "/concept-descriptions/$recent-changes",
		filterField: "$cd#id",
		hasWildcard: false,
	},
	{
		scope:       "$cd",
		route:       "/concept-descriptions/%s",
		filterField: "$cd#id",
		hasWildcard: true,
	},
}

var referableRouteMappings = []referableRouteMapping{
	// Submodel element collection endpoints can be narrowed via an ABAC filter.
	{
		scope:     "$sme",
		route:     "/submodels/%s/submodel-elements",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/submodels/%s/submodel-elements/$metadata",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/submodels/%s/submodel-elements/$value",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/submodels/%s/submodel-elements/$reference",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/submodels/%s/submodel-elements/$path",
		useFilter: true,
	},
	// Element route, descendants, and element sub-resources.
	{
		scope:              "$sme",
		route:              "/submodels/%s/submodel-elements/%s",
		useFilter:          false,
		includeDescendants: true,
	},
	// AAS Environment SME superpaths require an explicit $sme object.
	{
		scope:     "$sme",
		route:     "/shells/*/submodels/%s/submodel-elements",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/shells/*/submodels/%s/submodel-elements/$metadata",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/shells/*/submodels/%s/submodel-elements/$value",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/shells/*/submodels/%s/submodel-elements/$reference",
		useFilter: true,
	},
	{
		scope:     "$sme",
		route:     "/shells/*/submodels/%s/submodel-elements/$path",
		useFilter: true,
	},
	{
		scope:              "$sme",
		route:              "/shells/*/submodels/%s/submodel-elements/%s",
		useFilter:          false,
		includeDescendants: true,
	},
}

// RouteWithFilter couples a concrete HTTP route pattern with an optional
// logical expression. When the route matches a request path, the expression
// (if present) is AND-ed into the overall filter used by the backend.
type RouteWithFilter struct {
	route string
	le    *grammar.LogicalExpression
}

func mapDescriptorValueToRoute(descriptorValue grammar.DescriptorValue, basePath string) []RouteWithFilter {
	return mapScopedIdentifierValueToRoute(
		descriptorValue.Scope,
		descriptorValue.ID,
		basePath,
		descriptorRouteMappings,
	)
}

func mapIdentifiableValueToRoute(identifiableValue grammar.IdentifiableValue, basePath string) []RouteWithFilter {
	return mapScopedIdentifierValueToRoute(
		identifiableValue.Scope,
		identifiableValue.ID,
		basePath,
		identifiableRouteMappings,
	)
}

func mapReferableValueToRoute(referableValue grammar.ReferableValue, basePath string) []RouteWithFilter {
	var routes = []RouteWithFilter{}

	if referableValue.Scope != "$sme" {
		return routes
	}

	idShortPath := strings.TrimSpace(referableValue.IDShortPath)
	if idShortPath == "" {
		return routes
	}

	lastPathSegment := idShortPath
	if idx := strings.LastIndex(idShortPath, "."); idx >= 0 && idx+1 < len(idShortPath) {
		lastPathSegment = idShortPath[idx+1:]
	}

	routeFilter := buildStringEqFilter("$sme."+idShortPath+"#idShort", lastPathSegment)

	submodel := "*"
	if !referableValue.ID.IsAll {
		submodel = common.EncodeString(referableValue.ID.ID)
	}
	for _, mapping := range referableRouteMappings {
		if mapping.scope != referableValue.Scope {
			continue
		}
		for _, route := range referablePathRoutes(basePath, mapping, submodel, idShortPath) {
			if mapping.useFilter {
				route.le = routeFilter
			}
			routes = append(routes, route)
		}
	}
	return routes
}

func referablePathRoutes(base string, mapping referableRouteMapping, submodel, element string) []RouteWithFilter {
	route := strings.Replace(mapping.route, "%s", submodel, 1)
	route = joinBasePath(base, strings.Replace(route, "%s", element, 1))
	routes := []RouteWithFilter{{route: route}}
	if mapping.includeDescendants {
		routes = append(routes, referableRouteVariants(route)...)
	}
	return routes
}

func referableRouteVariants(route string) []RouteWithFilter {
	return []RouteWithFilter{
		{route: route + "/**"},
		{route: route + ".*"},
		{route: route + ".*/**"},
		{route: route + "[*"},
		{route: route + "[*/**"},
	}
}

func mapScopedIdentifierValueToRoute(scope string, identifier grammar.Identifier, basePath string, mappings []scopedFilteredRouteMapping) []RouteWithFilter {
	routes := make([]RouteWithFilter, 0)
	for _, mapping := range mappings {
		if mapping.scope != scope {
			continue
		}

		if identifier.IsAll {
			routes = append(routes, buildWildcardRoute(basePath, mapping))
			continue
		}

		rawID := identifier.ID
		encodedID := common.EncodeString(rawID)
		extraFilter := buildStringEqFilter(mapping.filterField, rawID)

		if !mapping.hasWildcard {
			routes = append(routes, RouteWithFilter{
				route: joinBasePath(basePath, mapping.route),
				le:    extraFilter,
			})
			continue
		}

		routes = append(routes, RouteWithFilter{
			route: joinBasePath(basePath, fmt.Sprintf(mapping.route, encodedID)),
		})
	}

	return routes
}

func buildWildcardRoute(basePath string, mapping scopedFilteredRouteMapping) RouteWithFilter {
	if !mapping.hasWildcard {
		return RouteWithFilter{route: joinBasePath(basePath, mapping.route)}
	}

	return RouteWithFilter{
		route: joinBasePath(basePath, fmt.Sprintf(mapping.route, "*")),
	}
}

// SemanticObjectRoute describes a public route for a wildcard or a named policy object.
// Named objects on collection routes also constrain the returned resource identifier.
type SemanticObjectRoute struct {
	Kind              grammar.OBJECTTYPE
	Scope             string
	WildcardPattern   string
	IdentifierPattern string
	IdentifierSegment int
	FilterField       string
}

// SemanticObjectRoutes supplies the same route patterns to database policy publication.
func SemanticObjectRoutes() []SemanticObjectRoute {
	var routes []SemanticObjectRoute
	for _, family := range []struct {
		kind     grammar.OBJECTTYPE
		mappings []scopedFilteredRouteMapping
	}{{grammar.Identifiable, identifiableRouteMappings}, {grammar.Descriptor, descriptorRouteMappings}} {
		for _, mapping := range family.mappings {
			filter := mapping.filterField
			if mapping.hasWildcard {
				filter = ""
			}
			routes = append(routes, SemanticObjectRoute{
				Kind: family.kind, Scope: mapping.scope, FilterField: filter,
				WildcardPattern:   routePatternExpression(buildWildcardRoute("", mapping).route, true),
				IdentifierPattern: routePatternExpression(mapping.route, true),
				IdentifierSegment: slices.Index(strings.Split(mapping.route, "/"), "%s") + 1,
			})
		}
	}
	for _, mapping := range referableRouteMappings {
		field := ""
		if mapping.useFilter {
			field = "element_subtree"
		}
		wildcards := referablePathRoutes("", mapping, "*", "%p")
		// Substitution happens in PostgreSQL after the public policy has been validated.
		for index, route := range referablePathRoutes("", mapping, "%i", "%p") {
			routes = append(routes, SemanticObjectRoute{
				Kind: grammar.Referable, Scope: mapping.scope, FilterField: field,
				WildcardPattern:   routePatternExpression(wildcards[index].route, true),
				IdentifierPattern: routePatternExpression(route.route, true),
				IdentifierSegment: slices.Index(strings.Split(route.route, "/"), "%i") + 1,
			})
		}
	}
	return routes
}

func buildStringEqFilter(fieldPath string, value string) *grammar.LogicalExpression {
	field := grammar.ModelStringPattern(fieldPath)
	standardString := grammar.StandardString(value)
	expr := grammar.LogicalExpression{
		Eq: grammar.ComparisonItems{
			grammar.Value{Field: &field},
			grammar.Value{StrVal: &standardString},
		},
	}
	return &expr
}

// AccessWithLE represents the outcome of matching a request path against a
// set of object definitions. If access is true, the optional LogicalExpression
// can be used to further constrain the result set (e.g. as an additional
// backend filter).
type AccessWithLE struct {
	access    bool
	le        *grammar.LogicalExpression
	coverages []semanticObjectCoverage
}

type objectMatchContext struct {
	identifiableResource SemanticResourceKind
}

func identifiableCollectionRoute(resource SemanticResourceKind) string {
	switch resource {
	case SemanticResourceAAS:
		return "/shells"
	case SemanticResourceSM:
		return "/submodels"
	case SemanticResourceCD:
		return "/concept-descriptions"
	default:
		return ""
	}
}

func (objects compiledRuleObjects) match(requestPath, basePath string, scope *objectMatchContext) AccessWithLE {
	requestPath = normalizeRoutePath(requestPath)
	identifiedPath := requestPath
	if scope != nil {
		target := identifiableCollectionRoute(scope.identifiableResource)
		if target == "" {
			return AccessWithLE{}
		}
		identifiedPath = normalizeRoutePath(joinBasePath(basePath, target))
	}
	var filters []grammar.LogicalExpression
	var coverages []semanticObjectCoverage
	for _, object := range objects {
		path := requestPath
		if object.kind == grammar.Identifiable {
			path = identifiedPath
		} else if scope != nil && object.kind != grammar.Route {
			continue
		}
		before := len(filters)
		if object.match(path, &filters) {
			return AccessWithLE{access: true}
		}
		if len(filters) > before {
			coverages = append(coverages, object.coverages...)
		}
	}
	if len(filters) == 0 {
		return AccessWithLE{}
	}
	return AccessWithLE{access: true, le: &grammar.LogicalExpression{Or: filters}, coverages: coverages}
}

func (object compiledObject) match(path string, filters *[]grammar.LogicalExpression) bool {
	for _, route := range object.routes {
		if route.pattern.MatchString(path) {
			if route.filter == nil {
				return true
			}
			*filters = append(*filters, *route.filter)
		}
	}
	return false
}

func mappedObjectRoutes(object grammar.ObjectItem, basePath string) []RouteWithFilter {
	switch object.Kind {
	case grammar.Descriptor:
		if object.Descriptor != nil {
			return mapDescriptorValueToRoute(*object.Descriptor, basePath)
		}
	case grammar.Identifiable:
		if object.Identifiable != nil {
			return mapIdentifiableValueToRoute(*object.Identifiable, basePath)
		}
	case grammar.Referable:
		if object.Referable != nil {
			return mapReferableValueToRoute(*object.Referable, basePath)
		}
	}
	return nil
}
