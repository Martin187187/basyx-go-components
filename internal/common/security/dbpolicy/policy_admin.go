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
	"strconv"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
)

// PolicyAdmin performs the fixed scope-bound draft administration operations.
type PolicyAdmin struct{ *payloadLogin }
type policyAudit struct {
	WithoutEvidence bool   `json:"withoutEvidence,omitempty"`
	IncludeActor    bool   `json:"includeActor"`
	Subject         string `json:"subject,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	ClientID        string `json:"clientID,omitempty"`
	RequestID       string `json:"requestID,omitempty"`
	CorrelationID   string `json:"correlationID,omitempty"`
}

// OpenPolicyAdmin opens the independently bound PostgreSQL policy administration login.
func OpenPolicyAdmin(ctx context.Context, cfg *common.Config, service string) (*PolicyAdmin, error) {
	login, err := openLogin(ctx, cfg, service, "RLS_PV_POLICY_ADMIN_DSN", "RLS_PV_POLICY_ADMIN_BINDING_KEY_FILE", common.OpenPolicyAdminPool)
	if login == nil || err != nil {
		return nil, err
	}
	return &PolicyAdmin{login}, nil
}

// BeginDraftAction binds a verified subject to the selected draft operation and target.
func (a *PolicyAdmin) BeginDraftAction(ctx context.Context, version int64, action string) (*sql.Tx, error) {
	req, err := draftActionEnvelope(ctx, version, action)
	if err != nil {
		return nil, err
	}
	return a.beginPolicyWrite(ctx, req)
}

func draftActionEnvelope(ctx context.Context, version int64, action string) (requestEnvelope, error) {
	if !auth.IsAuthenticated(ctx) {
		return requestEnvelope{}, common.NewErrDenied("ABACPOLICY-ADMIN-CALLER authenticated identity required")
	}
	id := strconv.FormatInt(version, 10)
	op, ok := auth.OperationFromContext(ctx)
	raw, matched := strings.CutPrefix(op.Path, "/security/abac/policy-versions/")
	raw, suffix := strings.CutSuffix(raw, "/"+action)
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if (action != "reject" && action != "clone" && action != "validate" && action != "activate") || !ok || !matched || !suffix || err != nil || version <= 0 || parsed != version {
		return requestEnvelope{}, common.NewErrDenied("ABACPOLICY-ADMIN-TARGET verified draft target required")
	}
	return requestEnvelope{Method: "POST", Path: op.Path, Identifier: id}, nil
}

// BeginDraftImport binds the compiled draft and its source metadata to the authorized POST.
func (a *PolicyAdmin) BeginDraftImport(ctx context.Context, payload string) (*sql.Tx, error) {
	if !auth.IsAuthenticated(ctx) {
		return nil, common.NewErrDenied("ABACPOLICY-ADMIN-CALLER authenticated identity required")
	}
	op, ok := auth.OperationFromContext(ctx)
	if !ok || (op.Path != "/security/abac/policy-versions" && op.Path != "/security/abac/policy-versions/") {
		return nil, common.NewErrDenied("ABACPOLICY-ADMIN-TARGET verified import target required")
	}
	hash := sha256.Sum256([]byte(payload))
	return a.beginPolicyWrite(ctx, requestEnvelope{Method: "POST", Path: op.Path, MutationHash: hex.EncodeToString(hash[:])})
}

// BeginDraftEdit authorizes reading the current draft under its scoped publication lock.
func (a *PolicyAdmin) BeginDraftEdit(ctx context.Context, version int64) (*sql.Tx, error) {
	req, err := draftEditEnvelope(ctx, version)
	if err != nil {
		return nil, err
	}
	return a.beginPolicyWrite(ctx, req)
}

// BindDraftEdit signs the proposed materialization on the authorized draft transaction.
func (a *PolicyAdmin) BindDraftEdit(ctx context.Context, tx *sql.Tx, version int64, payload string) error {
	req, err := draftEditEnvelope(ctx, version)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(payload))
	req = policyWriteEnvelope(ctx, req)
	req.MutationHash = hex.EncodeToString(digest[:])
	if err := a.authorizeEnvelope(ctx, &req); err != nil {
		return err
	}
	return bind(ctx, tx, a.key, req)
}

func draftEditEnvelope(ctx context.Context, version int64) (requestEnvelope, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || version <= 0 || !auth.IsAuthenticated(ctx) {
		return requestEnvelope{}, common.NewErrDenied("ABACPOLICY-ADMIN-TARGET verified draft edit required")
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: strconv.FormatInt(version, 10)}, nil
}

func (a *PolicyAdmin) beginPolicyWrite(ctx context.Context, req requestEnvelope) (*sql.Tx, error) {
	return a.beginOperation(ctx, policyWriteEnvelope(ctx, req), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

func policyWriteEnvelope(ctx context.Context, req requestEnvelope) requestEnvelope {
	audit := history.FromContext(ctx)
	req.PolicyAudit = &policyAudit{
		WithoutEvidence: !history.ActiveConfig().EvidenceEnabled, IncludeActor: audit.ActorSubject != "", Subject: strings.TrimSpace(audit.ActorSubject),
		Issuer: strings.TrimSpace(audit.ActorIssuer), ClientID: strings.TrimSpace(audit.ClientID),
		RequestID: audit.RequestID, CorrelationID: audit.CorrelationID,
	}
	return req
}

// BeginPolicyInspection binds a policy-inspection GET to one scope and snapshot.
func (a *PolicyAdmin) BeginPolicyInspection(ctx context.Context, version int64) (*sql.Tx, error) {
	op, ok := auth.OperationFromContext(ctx)
	var id string
	if version != 0 {
		id = strconv.FormatInt(version, 10)
	}
	if !ok || op.Method != "GET" {
		return nil, common.NewErrDenied("ABACPOLICY-ADMIN-TARGET verified policy GET required")
	}
	name := strings.TrimSpace(chi.URLParamFromCtx(ctx, "name"))
	kind := auth.CanonicalPolicyDefinitionKind(chi.URLParamFromCtx(ctx, "kind"))
	return a.beginOperation(ctx, requestEnvelope{Method: "GET", Path: op.Path, Identifier: id, PolicyDefinitionName: name, PolicyDefinitionKind: kind},
		&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}
