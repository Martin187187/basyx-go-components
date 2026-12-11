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

package common

import (
	"strings"
	"testing"
)

func TestDatabaseAuthorizationMode(t *testing.T) {
	for _, tc := range []struct {
		value            string
		enabled, invalid bool
	}{
		{"", false, false}, {"false", false, false}, {"true", true, false}, {"1", true, false}, {"invalid", false, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("RLS_PV_ENABLED", tc.value)
			enabled, err := policyEnforcementEnabled()
			if (err != nil) != tc.invalid || enabled != tc.enabled {
				t.Fatalf("policyEnforcementEnabled() = %v, %v", enabled, err)
			}
		})
	}
}

func TestReleaseQualificationPrecedesDatabaseConnection(t *testing.T) {
	t.Setenv("RLS_PV_ENABLED", "true")
	cfg, err := LoadConfig("")
	if enforcementRehearsal {
		if err != nil || !cfg.PolicyEnforcementEnabled {
			t.Fatalf("rehearsal configuration rejected: %v", err)
		}
		return
	}
	if cfg != nil || err == nil || !strings.Contains(err.Error(), "CONFIG-ENFORCEMENT-UNQUALIFIED") {
		t.Fatalf("production configuration admitted an incomplete migration: %v", err)
	}
}
