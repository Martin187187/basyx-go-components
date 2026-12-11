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

// Package dbpolicy binds verified request identity to protected database operations.
package dbpolicy

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// DescriptionPath names the static service profile protected by the READ policy.
const DescriptionPath = "/description"

// GuardDescription serves the generated response after the bound reader checks the active policy.
func (r *Reader) GuardDescription(primary *sql.DB, next http.Handler) http.HandlerFunc {
	return r.guardStaticRoute(primary, next, requestEnvelope{Method: http.MethodGet, Path: DescriptionPath},
		"basyx_enforcement.description_allowed", "Description")
}

// GuardVerification admits the exact EXECUTE request before inspecting the submitted package.
func (r *Reader) GuardVerification(primary *sql.DB, next http.Handler) http.HandlerFunc {
	return r.guardStaticRoute(primary, next, requestEnvelope{Method: http.MethodPost, Path: common.VerificationPath},
		"basyx_enforcement.verification_allowed", "Verification")
}

func (r *Reader) guardStaticRoute(primary *sql.DB, next http.Handler, envelope requestEnvelope, function, operation string) http.HandlerFunc {
	code := "ENFORCEMENT-" + strings.ToUpper(operation) + "-"
	return func(w http.ResponseWriter, req *http.Request) {
		if r == nil {
			_ = common.WriteErrorResponse(w, errors.New(code+"READER scoped reader required"), http.StatusServiceUnavailable, "Middleware", operation, "Unavailable")
			return
		}
		allowed, err := r.staticRouteAllowed(req.Context(), primary, envelope, function)
		if err != nil {
			slog.ErrorContext(req.Context(), "Scoped policy decision failed", "error.code", code+"CHECK", "error", err)
			_ = common.WriteErrorResponse(w, errors.New(code+"CHECK policy decision unavailable"), http.StatusServiceUnavailable, "Middleware", operation, "Unavailable")
			return
		}
		if !allowed {
			_ = common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied")
			return
		}
		next.ServeHTTP(w, req)
	}
}

func (r *Reader) staticRouteAllowed(ctx context.Context, primary *sql.DB, envelope requestEnvelope, function string) (bool, error) {
	var allowed bool
	err := r.read(ctx, primary, envelope, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func(function)).ToSQL()
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
	})
	return allowed, err
}
