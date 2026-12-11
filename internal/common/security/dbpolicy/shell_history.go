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
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/jackc/pgx/v5/pgconn"
)

// ReadShellHistory returns the exact addressed Shell version after its scoped historical READ decision.
func (r *Reader) ReadShellHistory(ctx context.Context, primary *sql.DB, identifier string, at time.Time) (map[string]any, error) {
	request := requestEnvelope{Identifier: identifier, ShellHistoryAt: historyCutoff(at)}
	result, err := r.readHistoricalDocument(ctx, primary, request, ShellCollection+"/", "read_shell_history", "DBPOLICY-SHELLHISTORY")
	if err != nil {
		return nil, historyReadError(err, "AASREPO-HISTORY", "ENFORCEMENT-SHELLHISTORY", "AAS", "Shell")
	}
	return result, nil
}

// ReadSubmodelHistory returns the exact addressed Submodel version after its scoped historical READ decision.
func (r *Reader) ReadSubmodelHistory(ctx context.Context, primary *sql.DB, identifier string, at time.Time) (map[string]any, error) {
	request := requestEnvelope{Identifier: identifier, SubmodelHistoryAt: historyCutoff(at)}
	result, err := r.readHistoricalDocument(ctx, primary, request, SubmodelCollection+"/", "read_submodel_history", "DBPOLICY-SMHISTORY")
	if err != nil {
		return nil, historyReadError(err, "SMREPO-HISTORY", "ENFORCEMENT-SMHISTORY", "Submodel", "Submodel")
	}
	return result, nil
}

func historyCutoff(at time.Time) string {
	if at.IsZero() {
		return "latest"
	}
	return strconv.FormatInt(at.UnixMicro(), 10)
}

func (r *Reader) readHistoricalDocument(ctx context.Context, primary *sql.DB, request requestEnvelope, prefix, function, code string) (map[string]any, error) {
	var raw []byte
	err := r.readRootRequest(ctx, primary, request, prefix, "/$history", func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement." + function)).ToSQL()
		if err != nil {
			return fmt.Errorf("%s-QUERY: %w", code, err)
		}
		return tx.QueryRowContext(ctx, query, args...).Scan(&raw)
	})
	if err != nil {
		return nil, fmt.Errorf("%s-EXEC: %w", code, err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, common.NewInternalServerError(code + "-DECODE " + err.Error())
	}
	return document, nil
}

func historyReadError(err error, code, sqlCode, resource, displayResource string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "42501":
			return common.NewErrDenied(code + "-DENIED historical " + displayResource + " read denied")
		case pg.Code == "P0002" && pg.Message == sqlCode+"-FILTERED":
			return common.NewErrNotFound(code + "-FILTERED " + resource + " version is not visible with the active ABAC filter")
		case pg.Code == "P0002" && pg.Message == sqlCode+"-DELETED":
			return common.NewErrNotFound("HISTORY-GET-DELETED historical version is deleted at the requested date")
		case pg.Code == "P0002":
			return common.NewErrNotFound("HISTORY-GET-NOTFOUND no historical version found")
		case pg.Code == "22000":
			return common.NewInternalServerError(code + "-INTEGRITY historical version failed integrity verification")
		}
	}
	return err
}
