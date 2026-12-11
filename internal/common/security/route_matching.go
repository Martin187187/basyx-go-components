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

package auth

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
)

// Route patterns and authorization paths share one canonical notation: a "/"
// is always a separator of the router, and a slash or percent sign inside a
// path value is written as the encoded unit "%2F" or "%25". Wildcards consume
// whole units, so a match never starts or ends inside an encoded unit.
const (
	encodedSlashUnit   = "%2F"
	encodedPercentUnit = "%25"
	routeAnyUnits      = `(?:%2F|%25|[^%])*`
	routeSegmentUnits  = `(?:%2F|%25|[^%/])+`
)

var (
	authorizationSegmentEncoder = strings.NewReplacer("%", encodedPercentUnit, "/", encodedSlashUnit)
	encodedRouteUnitPattern     = regexp.MustCompile(`(?i)%2F|%25`)
)

// canonicalAuthorizationPath returns the path that ABAC matches ROUTE
// patterns against. It splits the request path at the separators the router
// sees, decodes each segment once and re-encodes only "%" and "/".
func canonicalAuthorizationPath(requestURL *url.URL) (string, error) {
	segments, err := routedPathSegments(requestURL)
	if err != nil {
		return "", err
	}
	lastIndex := len(segments) - 1
	for index, segment := range segments {
		if err := validateRequestPathSegment(segment, index > 0 && index < lastIndex); err != nil {
			return "", err
		}
		segments[index] = authorizationSegmentEncoder.Replace(segment)
	}
	return strings.Join(segments, "/"), nil
}

// routedPathSegments returns the decoded segments of the path the router
// matches. EscapedPath must not be used, because it falls back to re-escaping
// Path when RawPath holds bytes sent unescaped, which turns "%2F" into
// separators.
func routedPathSegments(requestURL *url.URL) ([]string, error) {
	segments := strings.Split(common.RoutedPath(requestURL), "/")
	for index, segment := range segments {
		decoded, err := common.DecodeRoutedPathParam(requestURL, segment)
		if err != nil {
			return nil, fmt.Errorf("SECURITY-AUTHPATH-DECODESEGMENT invalid percent-encoding in request path: %w", err)
		}
		segments[index] = decoded
	}
	return segments, nil
}

func validateRequestPathSegment(segment string, inner bool) error {
	switch {
	case segment == "." || segment == "..":
		return errors.New("SECURITY-AUTHPATH-DOTSEGMENT request path must not contain dot segments")
	case segment == "" && inner:
		return errors.New("SECURITY-AUTHPATH-EMPTYSEGMENT request path must not contain empty segments")
	case containsControlCharacter(segment):
		return errors.New("SECURITY-AUTHPATH-CONTROLCHAR request path must not contain control characters")
	default:
		return nil
	}
}

func containsControlCharacter(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] == 0x7F {
			return true
		}
	}
	return false
}

// normalizeRoutePath brings route patterns and authorization paths into an
// absolute form without a trailing slash. "*" stays the global wildcard.
func normalizeRoutePath(routePath string) string {
	switch routePath {
	case "":
		return "/"
	case "/", "*":
		return routePath
	}
	if !strings.HasPrefix(routePath, "/") {
		routePath = "/" + routePath
	}
	return strings.TrimSuffix(routePath, "/")
}

// canonicalRoutePattern validates a route pattern and returns its canonical
// spelling with upper-case encoded units.
func canonicalRoutePattern(pattern string) (string, error) {
	normalized := normalizeRoutePath(pattern)
	if normalized == "/" || normalized == "*" {
		return normalized, nil
	}
	segments := strings.Split(normalized, "/")
	for index := 1; index < len(segments); index++ {
		canonical, err := canonicalRoutePatternSegment(segments[index])
		if err != nil {
			return "", err
		}
		segments[index] = canonical
	}
	return strings.Join(segments, "/"), nil
}

func canonicalRoutePatternSegment(segment string) (string, error) {
	if segment == "" {
		return "", errors.New("SECURITY-ROUTEPATTERN-EMPTYSEGMENT route must not contain empty segments")
	}
	if segment == "." || segment == ".." {
		return "", errors.New("SECURITY-ROUTEPATTERN-DOTSEGMENT route must not contain dot segments")
	}
	if !strings.Contains(segment, "%") {
		return segment, nil
	}
	canonical := encodedRouteUnitPattern.ReplaceAllStringFunc(segment, strings.ToUpper)
	if strings.Count(canonical, "%") != len(encodedRouteUnitPattern.FindAllStringIndex(canonical, -1)) {
		return "", errors.New(`SECURITY-ROUTEPATTERN-PERCENT route may only use "%" in "%2F" (slash inside a value) or "%25" (percent sign inside a value)`)
	}
	return canonical, nil
}

// compileRoutePattern validates and compiles a route pattern. ROUTE patterns
// treat "*" as any units; mapped routes (segmentWildcards) treat "**" as any
// units and "*" as the units of one segment.
func compileRoutePattern(pattern string, segmentWildcards bool) (*regexp.Regexp, error) {
	canonical, err := canonicalRoutePattern(pattern)
	if err != nil {
		return nil, err
	}
	compiled, err := regexp.Compile(routePatternExpression(canonical, segmentWildcards))
	if err != nil {
		return nil, fmt.Errorf("SECURITY-ROUTEPATTERN-COMPILE route pattern cannot be compiled: %w", err)
	}
	return compiled, nil
}

func routePatternExpression(canonical string, segmentWildcards bool) string {
	expression := regexp.QuoteMeta(canonical)
	if segmentWildcards {
		expression = strings.ReplaceAll(expression, `\*\*`, routeAnyUnits)
		expression = strings.ReplaceAll(expression, `\*`, routeSegmentUnits)
	} else {
		expression = strings.ReplaceAll(expression, `\*`, routeAnyUnits)
	}
	return "^" + expression + "$"
}

type compiledRuleObjects []compiledObject

type compiledObject struct {
	kind      grammar.OBJECTTYPE
	routes    []compiledObjectRoute
	coverages []semanticObjectCoverage
}

type compiledObjectRoute struct {
	pattern *regexp.Regexp
	filter  *grammar.LogicalExpression
}

type routePatternKey struct {
	path             string
	segmentWildcards bool
}

// Route regular expressions and mapped row predicates belong to one immutable policy revision.
func prepareRuleRoutes(rules []materializedRule, basePath string) error {
	patterns := make(map[routePatternKey]*regexp.Regexp)
	for i := range rules {
		rule := &rules[i]
		rule.routes = make(compiledRuleObjects, 0, len(rule.objs))
		for _, item := range rule.objs {
			object, err := compileObjectRoutes(item, basePath, patterns)
			if err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
			rule.routes = append(rule.routes, object)
		}
	}
	return nil
}

func compileObjectRoutes(item grammar.ObjectItem, basePath string, patterns map[routePatternKey]*regexp.Regexp) (compiledObject, error) {
	object := compiledObject{kind: item.Kind}
	routes := mappedObjectRoutes(item, basePath)
	if item.Kind == grammar.Route && item.Route != nil {
		path := item.Route.Route
		if path != strings.TrimSpace(path) {
			return object, fmt.Errorf("ROUTE %q: SECURITY-ROUTEPATTERN-WHITESPACE route must not start or end with whitespace", path)
		}
		routes = []RouteWithFilter{{route: joinBasePath(basePath, path)}}
	}
	if item.Kind == grammar.Referable {
		object.coverages = semanticCoveragesForObject(item, SemanticResourceSME, basePath)
	}
	object.routes = make([]compiledObjectRoute, 0, len(routes))
	for _, route := range routes {
		key := routePatternKey{route.route, item.Kind != grammar.Route}
		pattern := patterns[key]
		if pattern == nil {
			var err error
			pattern, err = compileRoutePattern(key.path, key.segmentWildcards)
			if err != nil {
				if item.Kind == grammar.Route {
					return object, fmt.Errorf("ROUTE %q: %w", item.Route.Route, err)
				}
				return object, fmt.Errorf("%s route %q: %w", item.Kind, route.route, err)
			}
			patterns[key] = pattern
		}
		object.routes = append(object.routes, compiledObjectRoute{pattern: pattern, filter: route.le})
	}
	return object, nil
}
