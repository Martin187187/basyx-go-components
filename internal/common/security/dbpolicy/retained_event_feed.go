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
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
)

// MountRetainedEventFeed installs the archive reader and both static metadata routes.
func MountRetainedEventFeed(cfg *common.Config, router chi.Router, primary *sql.DB, reader *Reader, roots eventfeed.RetainedRootReads) error {
	if !cfg.Eventing.Feed.RetainedReadEnabled {
		return nil
	}
	if reader == nil || !cfg.ABAC.Enabled {
		return fmt.Errorf("ENFORCEMENT-EVENTFEED-START a scoped policy and reader are required")
	}
	service, err := eventfeed.NewRetainedService(common.NewEventFeedConfig(cfg), func(ctx context.Context, query eventfeed.RetainedSelection) (eventfeed.RetainedPage, error) {
		query.RootReads = roots
		return reader.readRetainedEvents(ctx, primary, query)
	})
	if err != nil {
		return err
	}
	common.AddServiceProfile(common.EventFeedServiceProfile)
	eventfeed.RegisterRoutes(router, service, func(handler http.Handler) http.Handler {
		return reader.guardRetainedEventRoute(primary, handler)
	})
	return nil
}

func (r *Reader) guardRetainedEventRoute(primary *sql.DB, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		op, ok := auth.OperationFromContext(request.Context())
		if !ok || op.Method != http.MethodGet ||
			(op.Path != eventfeed.EventsPath && op.Path != eventfeed.CapabilitiesPath && !strings.HasPrefix(op.Path, eventfeed.SchemaPath+"/")) {
			_ = common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied")
			return
		}
		r.guardStaticRoute(primary, next, requestEnvelope{Method: op.Method, Path: op.Path},
			"basyx_enforcement.retained_event_route_allowed", "EventFeed").ServeHTTP(w, request)
	}
}

func (r *Reader) readRetainedEvents(ctx context.Context, primary *sql.DB, selector eventfeed.RetainedSelection) (eventfeed.RetainedPage, error) {
	request := requestEnvelope{Method: http.MethodGet, Path: eventfeed.EventsPath, RetainedEvents: &selector}
	var result eventfeed.RetainedPage
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_retained_events")).
			Select("state", "event_position", "event_id", "event_type", "subject", "source", "event_time", "schema_url", "document").
			Prepared(true).ToSQL()
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		return readRetainedEventRows(rows, selector.Presentation, &result)
	})
	if err != nil {
		return eventfeed.RetainedPage{}, errors.New("ENFORCEMENT-EVENTFEED-READ retained event selection unavailable")
	}
	return result, nil
}

func readRetainedEventRows(rows *sql.Rows, presentation eventfeed.Presentation, page *eventfeed.RetainedPage) error {
	for rows.Next() {
		var state string
		var event eventfeed.FeedEvent
		var schema, payload string
		if err := rows.Scan(&state, &event.PublishSeq, &event.ID, &event.Type, &event.Subject, &event.Source,
			&event.Time, &schema, &payload); err != nil {
			return err
		}
		if state != "" {
			page.Checkpoint = state
			continue
		}
		if presentation == eventfeed.PresentationCompact {
			event.DataSchemaCompact, event.DataCompact = schema, payload
		} else {
			event.DataSchemaFull, event.DataFull = schema, payload
		}
		page.Events = append(page.Events, event)
	}
	return rows.Err()
}
