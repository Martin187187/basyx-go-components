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

package integration_tests

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func completeDPPIdentifierRules() []map[string]any {
	const whole = "$sme.digitalProductPassportId"
	var rules []map[string]any
	for _, route := range []string{"/v1/dppsByProductId/*", "/v1/dpps/*", "/v1/dppsByProductIds"} {
		for _, actor := range []string{"splitIdentifier", "restoredIdentifier"} {
			rules = append(rules, elementReadTestRule(actor, route, whole), elementReadTestRule(actor, route, whole+"#value"))
		}
		rules = append(rules, elementReadTestRule("restoredIdentifier", route), elementReadTestRule("hiddenCompleteIdentifier", route, whole))
	}
	return rules
}

func verifyCompleteDPPIdentifierRules(t *testing.T, reference, guarded string, token dppToken) {
	t.Helper()
	payload, err := json.Marshal(map[string][]string{"productIds": {lookupProductID}})
	require.NoError(t, err)
	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPost, "/v1/dppsByProductIds", payload},
		{http.MethodGet, "/v1/dppsByProductId/" + url.PathEscape(lookupProductID), nil},
		{http.MethodGet, "/v1/dpps/" + url.PathEscape(lookupDPPID), nil},
	} {
		t.Run("complete_identifier/"+tc.path, func(t *testing.T) {
			call := func(endpoint, actor string) testenv.HTTPResult {
				return testenv.DoHTTP(t, tc.method, endpoint+tc.path, tc.body, dppHeaders(token, actor))
			}
			plain := call(reference, "restoredIdentifier")
			require.Equal(t, http.StatusOK, plain.Status, string(plain.Body))
			require.Contains(t, string(plain.Body), lookupDPPID)
			for _, response := range []testenv.HTTPResult{call(reference, "splitIdentifier"), call(guarded, "restoredIdentifier")} {
				require.Equal(t, plain.Status, response.Status, string(response.Body))
				require.JSONEq(t, string(plain.Body), string(response.Body))
				if plain.Header.Get("ETag") != "" {
					require.Equal(t, plain.Body, response.Body)
				}
				require.Equal(t, plain.Header.Get("ETag"), response.Header.Get("ETag"))
			}
			hidden := call(reference, "hiddenCompleteIdentifier")
			split := call(guarded, "splitIdentifier")
			require.Empty(t, split.Header.Get("ETag"))
			require.Equal(t, hidden.Status, split.Status, string(split.Body))
			if tc.method == http.MethodPost {
				require.Equal(t, http.StatusOK, split.Status)
				require.JSONEq(t, `{"items":[]}`, string(split.Body))
				return
			}
			require.Equal(t, http.StatusNotFound, split.Status)
			require.Equal(t, directDPPError(t, hidden.Body), directDPPError(t, split.Body))
			if etag := plain.Header.Get("ETag"); etag != "" {
				require.Equal(t, http.MethodGet, tc.method)
				for _, actor := range []string{"splitIdentifier", "restoredIdentifier"} {
					headers := dppHeaders(token, actor)
					headers["If-None-Match"] = etag
					conditional := testenv.DoHTTP(t, tc.method, guarded+tc.path, nil, headers)
					if actor == "restoredIdentifier" {
						require.Equal(t, http.StatusNotModified, conditional.Status)
						require.Equal(t, etag, conditional.Header.Get("ETag"))
					} else {
						require.Equal(t, http.StatusNotFound, conditional.Status)
						require.Empty(t, conditional.Header.Get("ETag"))
					}
				}
			}
		})
	}
}
