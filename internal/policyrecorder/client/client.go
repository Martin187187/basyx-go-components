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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/protocol"
	"github.com/google/uuid"
)

type requestKey struct{}
type forwarded struct {
	bearer           string
	match, noneMatch []string
}

// Client delegates a single public mutation using deployment-bound mutual TLS and audience-bound OIDC.
type Client struct {
	http                                           *http.Client
	origin, scope, profile, requireMatch, identity string
}

// Open opens the public API's private recorder endpoint when explicitly configured.
func Open(ctx context.Context, cfg *common.Config, service string) (*Client, error) {
	origin := strings.TrimSpace(os.Getenv("RLS_PV_RECORDER_URL"))
	if origin == "" || !cfg.PolicyEnforcementEnabled {
		return nil, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("RECORDER-CLIENT-URL one HTTPS recorder origin required")
	}
	if !cfg.ABAC.Enabled || cfg.ReBAC.Enabled || cfg.General.EnableCustomMiddlewareHeaderInjection || cfg.General.SubmodelRegistryIntegration {
		return nil, fmt.Errorf("RECORDER-CLIENT-CONFIG supported standalone scoped ABAC profile required")
	}
	if os.Getenv("RLS_PV_PROTECTED_WRITER_DSN") != "" || os.Getenv("RLS_PV_WRITER_BINDING_KEY_FILE") != "" {
		return nil, fmt.Errorf("RECORDER-CLIENT-WRITER configure one protected mutation destination")
	}
	profile, err := protocol.Profile(cfg)
	if err != nil {
		return nil, err
	}
	identity, err := common.EnforcementDatabaseFingerprint(ctx)
	if err != nil {
		return nil, fmt.Errorf("RECORDER-CLIENT-DATABASE: %w", err)
	}
	ca, err := os.ReadFile(os.Getenv("RLS_PV_RECORDER_CA_FILE")) // #nosec G703 -- Deployment selects the private recorder's server trust bundle.
	if err != nil {
		return nil, fmt.Errorf("RECORDER-CLIENT-CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("RECORDER-CLIENT-TRUST invalid server CA")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("RLS_PV_RECORDER_CLIENT_CERT_FILE"), os.Getenv("RLS_PV_RECORDER_CLIENT_KEY_FILE"))
	if err != nil {
		return nil, fmt.Errorf("RECORDER-CLIENT-CERT: %w", err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second}
	httpClient := &http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	scope := cfg.ABAC.PolicyScope
	if scope == "" {
		scope = service
	}
	return &Client{http: httpClient, origin: strings.TrimSuffix(origin, "/"), scope: scope, profile: profile, identity: identity, requireMatch: strconv.FormatBool(cfg.Server.ConditionalRequests.RequireIfMatch)}, nil
}

// Close releases idle outbound recorder connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// Capture stores the original request credentials and conditions for this route's generated controller.
func (c *Client) Capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAuthenticated(r.Context()) || len(r.Header.Values("Authorization")) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		info := forwarded{bearer: r.Header.Get("Authorization"), match: r.Header.Values("If-Match"), noneMatch: r.Header.Values("If-None-Match")}
		r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxBody)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestKey{}, info)))
	})
}

// Patch submits an SDK-validated value and imports its committed receipt into the public conditional response.
func (c *Client) Patch(ctx context.Context, id, path string, body json.RawMessage) error {
	data, ok := ctx.Value(requestKey{}).(forwarded)
	op, has := auth.OperationFromContext(ctx)
	if !ok || !has || op.Method != http.MethodPatch ||
		!common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements/"+url.PathEscape(path)+"/$value") {
		return common.NewErrDenied("RECORDER-CLIENT-CONTEXT authenticated public mutation required")
	}
	attempt := uuid.NewString()
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, c.origin+op.Path, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("RECORDER-CLIENT-REQUEST: %w", err)
		}
		req.Header.Set("Authorization", data.bearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header["If-Match"], req.Header["If-None-Match"] = data.match, data.noneMatch
		req.Header.Set(protocol.Attempt, attempt)
		req.Header.Set(protocol.Scope, c.scope)
		req.Header.Set(protocol.DatabaseIdentity, c.identity)
		req.Header.Set(protocol.Recording, c.profile)
		req.Header.Set(protocol.RequireMatch, c.requireMatch)
		res, err := c.http.Do(req) // #nosec G107 G704 -- Only the configured HTTPS origin receives authenticated, canonically addressed recorder calls.
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		_ = res.Body.Close()
		return c.outcome(ctx, id, attempt, res)
	}
	return c.unavailable(ctx, attempt)
}

func (c *Client) outcome(ctx context.Context, id, attempt string, res *http.Response) error {
	if !protocol.MatchesDatabaseIdentity(res.Header, c.identity) ||
		res.Header.Get(protocol.Attempt) != attempt || res.Header.Get(protocol.State) != "complete" ||
		res.Header.Get(protocol.Scope) != c.scope || res.Header.Get(protocol.Recording) != c.profile {
		return c.unavailable(ctx, attempt)
	}
	switch res.StatusCode {
	case http.StatusNoContent:
		return conditional.RecordDelegatedUpdate(ctx, conditional.Ref(conditional.KindSubmodel, id), res.Header.Get("ETag"), "")
	case http.StatusPreconditionFailed, http.StatusPreconditionRequired:
		return conditional.RecordDelegatedUpdate(ctx, conditional.Ref(conditional.KindSubmodel, id), "", res.Header.Get(protocol.Condition))
	case http.StatusBadRequest:
		return common.NewErrBadRequest("SMREPO-PROTECTEDPATCH-VALUE unsupported Property")
	case http.StatusNotFound:
		return common.NewErrNotFound("SMREPO-PROTECTEDPATCH-NOTFOUND Property not found")
	case http.StatusForbidden:
		return common.NewErrDenied("SMREPO-PROTECTEDPATCH-DENIED Property update denied")
	case http.StatusConflict:
		return common.NewErrConflict("RECORDER-CLIENT-HISTORY incompatible previous state")
	default:
		return common.NewInternalServerError("RECORDER-CLIENT-FAILED recorded mutation failed")
	}
}

func (c *Client) unavailable(ctx context.Context, attempt string) error {
	slog.WarnContext(ctx, "private mutation receipt unresolved", "error.code", "RECORDER-CLIENT-UNRESOLVED", "attempt_id", attempt, "scope", c.scope)
	return common.NewErrServiceUnavailable("RECORDER-CLIENT-UNRESOLVED private mutation outcome requires reconciliation")
}
