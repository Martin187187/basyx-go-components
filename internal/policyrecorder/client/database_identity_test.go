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

// Package client forwards a qualified public Property update to its private recorder.

package client

import (
	"net/http"
	"strings"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/protocol"
	"github.com/stretchr/testify/require"
)

func TestRecorderReceiptRequiresOneMatchingDatabaseIdentity(t *testing.T) {
	expected := strings.Repeat("a", 64)
	c := &Client{scope: "alpha", profile: "audit-snapshot", identity: expected}
	const attempt = "attempt"
	for _, values := range [][]string{nil, {strings.Repeat("b", 64)}, {expected, expected}} {
		resp := &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header)}
		resp.Header.Set(protocol.Attempt, attempt)
		resp.Header.Set(protocol.Scope, c.scope)
		resp.Header.Set(protocol.Recording, c.profile)
		resp.Header.Set(protocol.State, "complete")
		for _, value := range values {
			resp.Header.Add(protocol.DatabaseIdentity, value)
		}
		require.True(t, common.IsErrServiceUnavailable(c.outcome(t.Context(), "urn:fixture:submodel", attempt, resp)))
	}
}
