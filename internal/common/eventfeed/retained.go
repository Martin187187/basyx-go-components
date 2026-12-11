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

package eventfeed

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EventsPath identifies the retained and live event page route.
const EventsPath = "/events"

// CapabilitiesPath identifies the static feed discovery document.
const CapabilitiesPath = "/.well-known/event-feed.json"
const retainedCursorVersion = 2

// RetainedRootReads describes which root routes the feed host can authorize.
type RetainedRootReads string

// The hosted root routes determine which captured event owners can be authorized.
const (
	RetainedShellReads    RetainedRootReads = "shell"
	RetainedSubmodelReads RetainedRootReads = "submodel"
	RetainedCombinedReads RetainedRootReads = "combined"
)

// RetainedSelection describes the validated feed selectors passed to the scoped reader.
type RetainedSelection struct {
	RootReads      RetainedRootReads `json:"rootReads"`
	AnchorID       string            `json:"anchorId,omitempty"`
	LegacyAnchor   int64             `json:"legacyAnchor,omitempty"`
	FromCursor     bool              `json:"fromCursor,omitempty"`
	RetentionFloor time.Time         `json:"retentionFloor"`
	Since          *time.Time        `json:"since,omitempty"`
	Filter         *parsedFilter     `json:"filter,omitempty"`
	Presentation   Presentation      `json:"presentation"`
	Limit          int               `json:"limit"`
}

// RetainedPage carries authorized records and the resume anchor disposition.
type RetainedPage struct {
	Checkpoint string
	Events     []FeedEvent
}

// RetainedReader reads a page with the active scoped policy.
type RetainedReader func(context.Context, RetainedSelection) (RetainedPage, error)

// NewRetainedService constructs the HTTP-only reader without starting storage workers.
func NewRetainedService(cfg Config, read RetainedReader) (*Service, error) {
	cfg.Enabled = true
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if read == nil {
		return nil, fmt.Errorf("EVENTFEED-RETAINED-READER scoped event reader required")
	}
	s := NewService(nil, cfg)
	s.retained = read
	return s, nil
}

func (s *Service) readRetained(ctx context.Context, query FeedQuery) (FeedResponse, error) {
	query, selector, err := retainedCursorSelection(query)
	if err != nil {
		return FeedResponse{}, err
	}
	if err = s.validateQuery(query); err != nil {
		return FeedResponse{}, err
	}
	selector.Filter, err = parseFilterParam(query.Filter)
	if err != nil {
		return FeedResponse{}, err
	}
	selector.Limit, selector.Since = query.Limit, query.Since
	selector.Presentation = normalizePresentation(query.Presentation)
	selector.RetentionFloor = s.now().Add(-s.cfg.MaxAge)
	result, err := s.retained(ctx, selector)
	if err != nil {
		return FeedResponse{}, err
	}
	return s.renderRetainedPage(query, result)
}

func (s *Service) renderRetainedPage(query FeedQuery, result RetainedPage) (FeedResponse, error) {
	switch result.Checkpoint {
	case "unknown":
		return FeedResponse{}, newQueryError("EVENTFEED-QUERY-LASTEVENT", "unknown lastEventId: "+query.LastEventID)
	case "pending":
		return FeedResponse{}, newQueryError("EVENTFEED-QUERY-LASTEVENT-PENDING",
			"event "+query.LastEventID+" is not yet available to resume from; retry shortly or use the response's cursor")
	}
	cursor := ""
	if len(result.Events) > query.Limit {
		visible := result.Events[:query.Limit]
		var err error
		cursor, err = marshalCursor(cursorData{Version: retainedCursorVersion, EventID: visible[len(visible)-1].ID,
			Since: query.Since, Filter: query.Filter, Presentation: normalizePresentation(query.Presentation)})
		if err != nil {
			return FeedResponse{}, err
		}
		result.Events = visible
	}
	return s.renderPage(result.Events, normalizePresentation(query.Presentation), cursor)
}

func retainedCursorSelection(query FeedQuery) (FeedQuery, RetainedSelection, error) {
	selection := RetainedSelection{AnchorID: query.LastEventID}
	if strings.TrimSpace(query.Cursor) == "" {
		return query, selection, nil
	}
	data, err := decodeCursorPayload(query.Cursor)
	if err != nil {
		return FeedQuery{}, RetainedSelection{}, newQueryError("EVENTFEED-QUERY-CURSOR", err.Error())
	}
	if data.Version != retainedCursorVersion {
		query, err = resolveCursorQuery(query)
		return query, RetainedSelection{FromCursor: true, LegacyAnchor: data.AfterSeq}, err
	}
	if data.EventID == "" || data.AfterSeq != 0 {
		return FeedQuery{}, RetainedSelection{}, newQueryError("EVENTFEED-QUERY-CURSOR", "cursor contains invalid content")
	}
	if err = validateCursorContext(query, data); err != nil {
		return FeedQuery{}, RetainedSelection{}, err
	}
	query.Since, query.Filter, query.Presentation = data.Since, data.Filter, data.Presentation
	return query, RetainedSelection{FromCursor: true, AnchorID: data.EventID}, nil
}
