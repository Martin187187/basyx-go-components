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

package policyrecorder

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/jackc/pgx/v5/pgconn"
)

func (h *handler) historyHead(ctx context.Context, tx *sql.Tx) (string, error) {
	if h.profile != "audit-snapshot" {
		return "", nil
	}
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.recorder_history_head")).Select("row_hash", "content_hash", "payload_type", "deleted", "snapshot").Prepared(true).ToSQL()
	var previous, content, kind sql.NullString
	var deleted sql.NullBool
	var raw json.RawMessage
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&previous, &content, &kind, &deleted, &raw)
	}
	if err != nil {
		return "", historyError(err)
	}
	if !previous.Valid {
		return "", nil
	}
	hash, err := history.CanonicalJSONHash(raw)
	if err != nil {
		return "", err
	}
	if hash != content.String || kind.String != history.PayloadTypeSnapshot || deleted.Bool {
		return "", common.NewErrConflict("RECORDER-HISTORY-HEAD live and historical predecessors require reconciliation")
	}
	return previous.String, nil
}

func appendHistory(ctx context.Context, tx *sql.Tx, identifier, previous string) error {
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.recorder_history_snapshot")).Prepared(true).ToSQL()
	var raw json.RawMessage
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&raw)
	}
	if err != nil {
		return historyError(err)
	}
	var snapshot map[string]any
	if err = json.Unmarshal(raw, &snapshot); err != nil {
		return fmt.Errorf("RECORDER-HISTORY-SNAPSHOT: %w", err)
	}
	event, err := history.PrepareRecordedSubmodelSnapshot(ctx, identifier, snapshot, previous)
	if err != nil {
		return err
	}
	proof, err := json.Marshal(map[string]any{"snapshot": raw, "timestamp": event.Timestamp, "rowHash": event.RowHash, "contentHash": event.ContentHash, "payloadHash": event.PayloadHash, "previousHash": event.PreviousHash})
	if err != nil {
		return fmt.Errorf("RECORDER-HISTORY-ENCODE: %w", err)
	}
	return call(ctx, tx, "basyx_enforcement.recorder_append_snapshot", string(proof))
}

func historyError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501":
			return common.NewErrDenied("RECORDER-HISTORY-DENIED protected history is unavailable")
		case "0A000":
			return common.NewErrBadRequest("RECORDER-HISTORY-SHAPE supported flat snapshot required")
		}
	}
	return fmt.Errorf("RECORDER-HISTORY-READ: %w", err)
}
