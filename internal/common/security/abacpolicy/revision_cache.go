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

package abacpolicy

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/doug-martin/goqu/v9"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

const (
	policyRefreshInterval = 250 * time.Millisecond
	policyMaxAge          = 2 * time.Second
)

type cachedPolicy struct {
	model     *auth.AccessModel
	versionID int64
	checked   time.Time
}

// An earlier observation can finish compiling after a later publication.
func (r *Repository) publishSnapshot(next *cachedPolicy) bool {
	for {
		current := r.activeModel.Load()
		if current != nil && current.checked.After(next.checked) {
			return false
		}
		if r.activeModel.CompareAndSwap(current, next) {
			return true
		}
	}
}

func (r *Repository) watchActiveRevision(ctx context.Context) {
	ticker := time.NewTicker(policyRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.clearActiveModel()
			return
		case <-ticker.C:
			timeout, cancel := context.WithTimeout(ctx, policyMaxAge)
			r.verifyRevision(timeout)
			cancel()
		}
	}
}

func (r *Repository) verifyRevision(ctx context.Context) {
	observed := time.Now()
	if err := r.refreshRevision(ctx, observed); err != nil {
		current := r.activeModel.Load()
		cleared := r.publishSnapshot(&cachedPolicy{checked: observed})
		if cleared && current != nil && current.model != nil {
			slog.ErrorContext(ctx, "Unable to verify active policy revision", "error.code", "ABACPOLICY-WATCH-REVISION", "error", err)
		}
	}
}

func (r *Repository) refreshRevision(ctx context.Context, observed time.Time) error {
	id, err := r.activeVersionID(ctx)
	if err != nil {
		return err
	}
	if current := r.activeModel.Load(); current != nil && current.model != nil && current.versionID == id {
		r.publishSnapshot(&cachedPolicy{model: current.model, versionID: id, checked: observed})
		return nil
	}
	// Versions are immutable once active. Load rules belonging to the same
	// version and confirm that it is still current after materialization.
	active, err := r.activePolicySnapshot(ctx)
	if err != nil {
		return err
	}
	confirmed := time.Now()
	id, err = r.activeVersionID(ctx)
	if err != nil {
		return err
	}
	if active.version.VersionID != id {
		return fmt.Errorf("ABACPOLICY-WATCH-CHANGED active policy changed during compilation")
	}
	active.observed = confirmed
	r.publishActivePolicy(active)
	return nil
}

func (r *Repository) activeVersionID(ctx context.Context) (int64, error) {
	q, args, err := goqu.Dialect("postgres").From(tablePolicyVersions).Select("version_id").
		Where(goqu.C("service_scope").Eq(r.serviceScope), goqu.C("status").Eq(StatusActive)).
		Prepared(true).ToSQL()
	var id int64
	if err == nil {
		err = r.db.QueryRowContext(ctx, q, args...).Scan(&id)
	}
	if err != nil {
		return 0, fmt.Errorf("ABACPOLICY-WATCH-READ: %w", err)
	}
	return id, nil
}
