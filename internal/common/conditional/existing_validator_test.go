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

package conditional

import (
	"net/http"
	"slices"
	"testing"
)

func TestExistingValidatorSetMatchesWriteConditions(t *testing.T) {
	fields := [][]string{nil, {""}, {"*"}, {"malformed"}, {`"7-aa"`}, {`W/"7-aa"`}, {`"7-aa-data"`}, {`"8-bb", W/"7-aa-data"`}, {`"8-bb"`, `"7-aa-data"`}, {`bad, "7-aa"`, `W/"8-bb"`}}
	for _, match := range fields {
		for _, none := range fields {
			header := http.Header{"If-Match": match, "If-None-Match": none}
			request := parseConditions(header)
			for _, required := range []bool{false, true} {
				set := request.existingValidators(required)
				for _, validator := range []string{"7-aa", "8-bb", "12-cc"} {
					accepted := (set.Include == nil || slices.Contains(set.Include, validator)) && !slices.Contains(set.Exclude, validator)
					want := evaluateWrite(request, newWriteTarget(true, validator, nil), required) == nil
					if accepted != want {
						t.Fatalf("If-Match %q If-None-Match %q required=%t validator=%q: got %t, want %t", match, none, required, validator, accepted, want)
					}
				}
			}
		}
	}
}
