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

// Package policyrecorder handles scoped, independently authenticated mutation attempts.
package policyrecorder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/protocol"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

var flatProperty = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,127}$`)

type attempt struct {
	id, identifier, property, path, digest string
	value                                  json.RawMessage
	header                                 http.Header
}

type result struct {
	condition string
	state     string
	status    int
	tag       string
}

type handler struct {
	profile      string
	identity     string
	writer       *dbpolicy.Writer
	scope, peer  string
	requireMatch bool
	slots        chan struct{}
}

// Handler configures the private PATCH endpoint for one authenticated workload and scope.
func Handler(ctx context.Context, cfg *common.Config, peer, scope string, oidc *auth.OIDC, writer *dbpolicy.Writer) (http.Handler, error) {
	if cfg == nil || oidc == nil || peer == "" || scope == "" || writer == nil {
		return nil, errors.New("RECORDER-HANDLER-CONFIG private identities, scope and recorder login required")
	}
	profile, err := protocol.Profile(cfg)
	if err != nil {
		return nil, err
	}
	identity, err := common.EnforcementDatabaseFingerprint(ctx)
	if err != nil {
		return nil, err
	}
	h := &handler{profile: profile, identity: identity, writer: writer, scope: scope, peer: peer, requireMatch: cfg.Server.ConditionalRequests.RequireIfMatch, slots: make(chan struct{}, 16)}
	r := chi.NewRouter()
	r.Use(h.admitPeer, oidc.Middleware)
	r.Patch(protocol.ValueRoute, h.patch)
	return r, nil
}

func (h *handler) admitPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		uris := r.TLS.PeerCertificates[0].URIs
		if len(uris) != 1 || uris[0].String() != h.peer {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case h.slots <- struct{}{}:
			defer func() { <-h.slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *handler) patch(w http.ResponseWriter, r *http.Request) {
	if !auth.IsAuthenticated(r.Context()) || len(r.Header.Values("Authorization")) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !protocol.MatchesDatabaseIdentity(r.Header, h.identity) ||
		r.Header.Get(protocol.Scope) != h.scope || r.Header.Get(protocol.Recording) != h.profile || r.Header.Get(protocol.RequireMatch) != strconv.FormatBool(h.requireMatch) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	a, status := h.parseAttempt(w, r)
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	out := h.execute(r.Context(), a)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(protocol.State, out.state)
	w.Header().Set(protocol.Attempt, a.id)
	w.Header().Set(protocol.Scope, h.scope)
	w.Header().Set(protocol.DatabaseIdentity, h.identity)
	w.Header().Set(protocol.Recording, h.profile)
	if out.condition != "" {
		w.Header().Set(protocol.Condition, out.condition)
	}
	if out.tag != "" {
		w.Header().Set("ETag", out.tag)
	}
	w.WriteHeader(out.status)
}

func (h *handler) parseAttempt(w http.ResponseWriter, r *http.Request) (attempt, int) {
	var a attempt
	a.id = r.Header.Get(protocol.Attempt)
	id, err := uuid.Parse(a.id)
	if len(r.Header.Values(protocol.Attempt)) != 1 || err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 || a.id != id.String() || r.URL.RawQuery != "" {
		return a, http.StatusBadRequest
	}
	a.path = r.URL.EscapedPath()
	a.property = chi.URLParam(r, "idShortPath")
	a.identifier, err = common.DecodeAPIIdentifier(chi.URLParam(r, "submodelIdentifier"))
	if err != nil || !flatProperty.MatchString(a.property) ||
		!common.MatchesResourcePath(a.path, "/submodels/", a.identifier, "/submodel-elements/"+a.property+"/$value") {
		return a, http.StatusBadRequest
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, protocol.MaxBody))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return a, http.StatusRequestEntityTooLarge
		}
		return a, http.StatusBadRequest
	}
	var value *string
	if err = json.Unmarshal(raw, &value); err != nil {
		return a, http.StatusBadRequest
	}
	a.value, a.header = raw, r.Header
	bodyHash := sha256.Sum256(a.value)
	intent, err := json.Marshal([]any{"property-patch-v1", h.peer, h.scope, h.profile, a.path, bodyHash, r.Header.Values("If-Match"), r.Header.Values("If-None-Match"), auth.ClaimsFromContext(r.Context())})
	if err != nil {
		return a, http.StatusInternalServerError
	}
	hash := sha256.Sum256(intent)
	a.digest = hex.EncodeToString(hash[:])
	return a, 0
}
