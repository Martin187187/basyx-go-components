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
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/jackc/pgx/v5/stdlib"
)

func poolStandbyMode(ctx context.Context, db *sql.DB) (bool, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, fmt.Errorf("DBPOLICY-READER-CHECKOUT: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return physicalStandbyMode(conn)
}

func physicalStandbyMode(conn *sql.Conn) (bool, error) {
	var standby bool
	err := conn.Raw(func(raw any) error {
		c, ok := raw.(*stdlib.Conn)
		if !ok {
			return fmt.Errorf("DBPOLICY-READER-PGX PostgreSQL connection metadata required")
		}
		switch c.Conn().PgConn().ParameterStatus("in_hot_standby") {
		case "on":
			standby = true
		case "off":
		default:
			return fmt.Errorf("DBPOLICY-READER-TOPOLOGY PostgreSQL did not report its recovery state")
		}
		return nil
	})
	return standby, err
}

func (r *Reader) read(ctx context.Context, primary *sql.DB, request requestEnvelope, read func(*sql.Tx) error) error {
	return r.readRequest(ctx, primary, request, func(tx *sql.Tx, attested requestEnvelope) error {
		if err := bind(ctx, tx, r.key, attested); err != nil {
			return err
		}
		return read(tx)
	})
}

type readSnapshot struct {
	connection *sql.Conn
	tx         *sql.Tx
	request    requestEnvelope
}

func (snapshot *readSnapshot) close() {
	_ = snapshot.tx.Rollback()
	_ = snapshot.connection.Close()
}

func (r *Reader) readRequest(ctx context.Context, primary *sql.DB, request requestEnvelope, read func(*sql.Tx, requestEnvelope) error) error {
	snapshot, err := r.openReadRequest(ctx, primary, request)
	if err != nil {
		return err
	}
	defer snapshot.close()
	if err = read(snapshot.tx, snapshot.request); err != nil {
		return err
	}
	if err = snapshot.tx.Commit(); err != nil {
		return fmt.Errorf("DBPOLICY-READ-COMMIT: %w", err)
	}
	return nil
}

func (r *Reader) openReadRequest(ctx context.Context, primary *sql.DB, request requestEnvelope) (*readSnapshot, error) {
	if err := r.authorizeEnvelope(ctx, &request); err != nil {
		return nil, err
	}
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-READ-CHECKOUT: %w", err)
	}
	snapshot, err := r.prepareReadSnapshot(ctx, primary, conn, request)
	if err != nil {
		_ = conn.Close()
	}
	return snapshot, err
}

func (r *Reader) prepareReadSnapshot(ctx context.Context, primary *sql.DB, conn *sql.Conn, request requestEnvelope) (*readSnapshot, error) {
	standby, err := physicalStandbyMode(conn)
	if err != nil {
		return nil, err
	}
	if standby != r.standby {
		return nil, common.NewErrServiceUnavailable("DBPOLICY-READ-TOPOLOGY protected database role changed")
	}
	if standby {
		request.Fence, err = awaitStandby(ctx, primary, conn)
		if err != nil {
			return nil, err
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-READ-BEGIN: %w", err)
	}
	return &readSnapshot{connection: conn, tx: tx, request: request}, nil
}

func awaitStandby(ctx context.Context, primary *sql.DB, reader *sql.Conn) (json.RawMessage, error) {
	if primary == nil {
		return nil, common.NewErrServiceUnavailable("DBPOLICY-STANDBY-PRIMARY authoritative writer is required")
	}
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.primary_read_fence")).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-STANDBY-PRIMARYQUERY: %w", err)
	}
	var fence []byte
	if err = primary.QueryRowContext(wait, q, args...).Scan(&fence); err != nil || len(fence) == 0 {
		return nil, common.NewErrServiceUnavailable("DBPOLICY-STANDBY-SOURCE authoritative PostgreSQL primary is unavailable")
	}
	q, args, err = goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.standby_read_ready", string(fence))).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-STANDBY-REPLAYQUERY: %w", err)
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		var ready bool
		if err = reader.QueryRowContext(wait, q, args...).Scan(&ready); err != nil {
			return nil, common.NewErrServiceUnavailable("DBPOLICY-STANDBY-REPLAY could not verify standby replay")
		}
		if ready {
			return fence, nil
		}
		select {
		case <-wait.Done():
			return nil, common.NewErrServiceUnavailable("DBPOLICY-STANDBY-FENCE replica has not confirmed the primary WAL position")
		case <-ticker.C:
		}
	}
}

func (r *Reader) signedRead(ctx context.Context, primary *sql.DB, request requestEnvelope, use func(*sql.Tx, string, string) error) error {
	return r.readRequest(ctx, primary, request, func(tx *sql.Tx, attested requestEnvelope) error {
		body, signature, err := signedRequest(ctx, tx, r.key, attested)
		if err != nil {
			return err
		}
		return use(tx, body, signature)
	})
}
