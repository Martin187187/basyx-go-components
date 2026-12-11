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

package dbpolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"

	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// BeginRecording binds the independently verified private request to a new primary transaction.
func (w *Writer) BeginRecording(ctx context.Context, path, identifier, elementPath string, raw json.RawMessage, attempt, intent, profile string) (*sql.Tx, error) {
	if !auth.IsAuthenticated(ctx) || !matchesPropertyValuePath(path, identifier, elementPath) {
		return nil, fmt.Errorf("DBPOLICY-RECORDER-IDENTITY verified caller and canonical resource required")
	}
	if w.rebacEnabled {
		return nil, fmt.Errorf("DBPOLICY-RECORDER-RELATIONSHIPS recorder qualification requires ABAC-only configuration")
	}
	digest := sha256.Sum256(raw)
	req := requestEnvelope{Scope: w.scope, Method: "PATCH", Path: path, Identifier: identifier, ElementPath: elementPath, Claims: auth.ClaimsFromContext(ctx),
		SubjectKeys: []string{}, MutationHash: hex.EncodeToString(digest[:]), AttemptID: attempt, IntentHash: intent, RecordingProfile: profile}
	return w.beginBound(ctx, req, nil)
}
