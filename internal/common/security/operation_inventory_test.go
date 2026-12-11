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
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDocumentedOperationInventoryMatchesMappedRights(t *testing.T) {
	doc, err := os.ReadFile("../../../docu/security/POLICY_ENFORCEMENT_OPERATIONS.md")
	require.NoError(t, err)
	want := make(map[MappedRoute]string)
	for _, entry := range mapMethodAndPatternToRightsData {
		var rights []string
		for _, right := range entry.Rights {
			rights = append(rights, string(right))
		}
		route := MappedRoute{Method: entry.Method, Pattern: entry.Pattern}
		value := strings.Join(rights, ", ")
		if existing, found := want[route]; found {
			value = existing + " / " + value
		}
		want[route] = value
	}
	for _, route := range declaredServiceRoutes(t, "../../../cmd/companylookupservice/openapi.yaml") {
		if unclassifiedCompanyOperation(route) {
			want[route] = "Public"
		}
	}
	actual := make(map[MappedRoute]string)
	for _, line := range strings.Split(string(doc), "\n") {
		fields := strings.Split(line, " | ")
		if len(fields) != 5 || !strings.HasPrefix(fields[1], "`") {
			continue
		}
		route := MappedRoute{Method: strings.TrimPrefix(fields[0], "| "), Pattern: strings.Trim(fields[1], "`")}
		_, duplicate := actual[route]
		require.Falsef(t, duplicate, "duplicate inventory row for %v", route)
		actual[route] = fields[2]
	}
	require.Equal(t, want, actual)
}
