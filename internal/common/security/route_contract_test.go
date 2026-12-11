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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestServiceOpenAPIOperationsHaveRightsMappings(t *testing.T) {
	specs, err := filepath.Glob("../../../cmd/*/openapi.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, specs)
	for _, spec := range specs {
		service := filepath.Base(filepath.Dir(spec))
		t.Run(service, func(t *testing.T) {
			for _, route := range declaredServiceRoutes(t, spec) {
				if service == "companylookupservice" && unclassifiedCompanyOperation(route) {
					continue
				}
				rights, mapped := rightsForMappedRoute(route.Method, route.Pattern)
				require.Truef(t, mapped, "%s %s has no rights mapping", route.Method, route.Pattern)
				require.NotEmptyf(t, rights, "%s %s has an empty rights mapping", route.Method, route.Pattern)
			}
		})
	}
}

func declaredServiceRoutes(t *testing.T, file string) []MappedRoute {
	t.Helper()
	data, err := os.ReadFile(file) // #nosec G304 -- Input comes from the fixed cmd/*/openapi.yaml test glob.
	require.NoError(t, err)

	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(data, &spec))
	methods := []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}
	var routes []MappedRoute
	for path, operations := range spec.Paths {
		if path == "/v1/dpps/{dppId}/elements/{elementIdPath}" {
			path = "/v1/dpps/{dppId}/elements/*"
		}
		for _, method := range methods {
			if _, declared := operations[method]; declared {
				routes = append(routes, MappedRoute{Method: strings.ToUpper(method), Pattern: path})
			}
		}
	}
	require.NotEmpty(t, routes)
	return routes
}

func unclassifiedCompanyOperation(route MappedRoute) bool {
	switch route.Pattern {
	case "/companies":
		return route.Method == http.MethodGet || route.Method == http.MethodPost
	case "/companies/{companyIdentifier}":
		return route.Method == http.MethodGet || route.Method == http.MethodPut || route.Method == http.MethodDelete
	default:
		return false
	}
}

func TestQueryAndLookupPOSTsRequireRead(t *testing.T) {
	for _, pattern := range []string{
		"/query/shell-descriptors",
		"/query/submodel-descriptors",
		"/query/concept-descriptions",
		"/query/submodels",
		"/query/shells",
		"/v1/dppsByProductIds",
		"/lookup/shellsByAssetLink",
	} {
		t.Run(pattern, func(t *testing.T) {
			rights, mapped := rightsForMappedRoute(http.MethodPost, pattern)
			require.True(t, mapped)
			require.Equal(t, [][]grammar.RightsEnum{{grammar.RightsEnumREAD}}, rights)
		})
	}
}
