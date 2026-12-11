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
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

func shellDescriptorMutationRequest(ctx context.Context, method string) (requestEnvelope, bool) {
	op, found := auth.OperationFromContext(ctx)
	part, addressed := strings.CutPrefix(op.Path, auth.ShellDescriptorCollection+"/")
	if !found || !addressed || op.Method != method {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(part)
	if err != nil || !common.MatchesResourcePath(op.Path, auth.ShellDescriptorCollection+"/", id, "") {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id}, true
}

// HasShellDescriptorDeleteGrant checks the scoped relation for the addressed Descriptor.
func (w *Writer) HasShellDescriptorDeleteGrant(ctx context.Context) (bool, error) {
	request, ok := shellDescriptorMutationRequest(ctx, http.MethodDelete)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_descriptor_delete_admission")
}

// DeleteShellDescriptor removes one authorized Shell Descriptor and its owned rows.
func (w *Writer) DeleteShellDescriptor(ctx context.Context, id string) error {
	cfg, configured := common.ConfigFromContext(ctx)
	request, ok := shellDescriptorMutationRequest(ctx, http.MethodDelete)
	if !ok || !configured || request.Identifier != id {
		return common.NewErrDenied("AASREG-DELAASDESC-DENIED AAS Descriptor access not allowed")
	}
	hash := sha256.Sum256(nil)
	request.MutationHash = hex.EncodeToString(hash[:])
	integratedDiscovery := cfg.General.DiscoveryIntegration
	request.DescriptorDelete = &integratedDiscovery
	tx, err := w.beginOperation(ctx, request, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return conditional.CommitProtectedDelete(ctx, tx, conditional.Ref(conditional.KindAASDescriptor, id), func(remove bool) (int64, error) {
		return executeShellDescriptorDelete(ctx, tx, remove)
	})
}

func executeShellDescriptorDelete(ctx context.Context, tx *sql.Tx, remove bool) (int64, error) {
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.delete_shell_descriptor", remove)).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("DBPOLICY-SHELLDESCDELETE-QUERY: %w", err)
	}
	var revision int64
	err = tx.QueryRowContext(ctx, query, args...).Scan(&revision)
	switch {
	case err == nil:
		return revision, nil
	case common.IsPostgresErrorCode(err, "42501"):
		return 0, common.NewErrDenied("AASREG-DELAASDESC-DENIED AAS Descriptor access not allowed")
	case common.IsPostgresErrorCode(err, "P0002"):
		return 0, common.NewErrNotFound("AAS Descriptor not found")
	case common.IsPostgresErrorCode(err, "0A000"):
		return 0, common.NewErrServiceUnavailable("AASREG-DELAASDESC-PROFILE unsupported Shell Descriptor DELETE policy")
	default:
		return 0, fmt.Errorf("DBPOLICY-SHELLDESCDELETE-EXEC: %w", err)
	}
}
