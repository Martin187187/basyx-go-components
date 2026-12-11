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

// Package protocol defines the private recorder request and receipt contract.
package protocol

import (
	"errors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"net/http"
)

// Private recorder header names, qualified route and maximum body size.
const (
	Attempt          = "X-BaSyx-Recorder-Attempt"
	State            = "X-BaSyx-Recorder-State"
	Scope            = "X-BaSyx-Recorder-Scope"
	Recording        = "X-BaSyx-Recorder-Profile"
	RequireMatch     = "X-BaSyx-Recorder-Require-If-Match"
	DatabaseIdentity = "X-BaSyx-Recorder-Database-Identity"
	Condition        = "X-BaSyx-Recorder-Condition"
	ValueRoute       = "/submodels/{submodelIdentifier}/submodel-elements/{idShortPath}/$value"
	MaxBody          = 1 << 20
)

// MatchesDatabaseIdentity checks the single peer binding on a private request or receipt.
func MatchesDatabaseIdentity(headers http.Header, expected string) bool {
	values := headers.Values(DatabaseIdentity)
	return expected != "" && len(values) == 1 && values[0] == expected
}

// Profile returns the qualified recording contract for both ends of a delegated write.
func Profile(cfg *common.Config) (string, error) {
	if cfg.History.Evidence.Enabled || cfg.Eventing.Feed.Enabled || cfg.Eventing.TransportsEnabled() {
		return "", errors.New("RECORDER-START-SINK configured recording profile requires qualified fixed recording operations")
	}
	if cfg.History.Mode == "" || cfg.History.Mode == history.ModeOff {
		return "off", nil
	}
	if cfg.History.Mode == history.ModeAudit && (cfg.History.AuditIdentityMode == "" || cfg.History.AuditIdentityMode == history.AuditIdentityNone) &&
		(cfg.History.FullSnapshotInterval == 0 || cfg.History.FullSnapshotInterval == history.DefaultFullSnapshotInterval) {
		return "audit-snapshot", nil
	}
	return "", errors.New("RECORDER-START-HISTORY supported audit profile requires a full snapshot and audit identity mode none")
}
