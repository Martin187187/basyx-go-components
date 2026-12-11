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
	"net/http"
	"strconv"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/jackc/pgx/v5/pgconn"
)

const dppHistoryPrefix = "/v1/dppsByIdAndDate/"

// DPPHistoryProjection holds the selected members and the optional compressed section name.
type DPPHistoryProjection struct {
	Metadata, Content, Compound json.RawMessage
	Section                     string
}

// ReadDPPHistory authorizes the dated snapshot and returns only its selected metadata and content.
func (r *Reader) ReadDPPHistory(ctx context.Context, primary *sql.DB, revision int64, id string, date time.Time, representation string) (DPPHistoryProjection, error) {
	at := "zero"
	if !date.IsZero() {
		at = strconv.FormatInt(date.UnixMicro(), 10)
	}
	req := requestEnvelope{Method: http.MethodGet, Path: dppHistoryPrefix + productPathEncoder.Replace(id),
		Identifier: id, DPPRepresentation: representation, DPPRevision: revision, DPPHistoryAt: at}
	var projection DPPHistoryProjection
	var section sql.NullString
	var content []byte
	var compound []byte
	err := r.signedRead(ctx, primary, req, func(tx *sql.Tx, body, signature string) error {
		q, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.dpp_by_id_at", body, signature)).Select("metadata", "content", "section", "compound").Prepared(true).ToSQL()
		if err != nil {
			return fmt.Errorf("DPP-READDATE-QUERY: %w", err)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&projection.Metadata, &content, &section, &compound)
	})
	if err != nil {
		return DPPHistoryProjection{}, dppHistoryReadError(id, err)
	}
	projection.Content = content
	projection.Section = section.String
	projection.Compound = compound
	return projection, nil
}

func dppHistoryReadError(id string, err error) error {
	if dppReadDenied(err) {
		return common.NewErrDenied("DPP-READDATE-DENIED access denied")
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "P0002":
			return dppHistoryMissingError(id, pg)
		case "22000":
			return common.NewInternalServerError("DPP-READDATE-INTEGRITY historical version failed integrity verification")
		}
	}
	return common.NewErrServiceUnavailable("DPP-READDATE-PROTECTED database authorization or historical projection unavailable")
}

func dppHistoryMissingError(id string, pg *pgconn.PgError) error {
	switch pg.Message {
	case "ENFORCEMENT-DPP-HISTORY-FILTERED":
		return dppHistoryShellError(id, "AASREPO-HISTORY-FILTERED AAS version is not visible with the active ABAC filter")
	case "ENFORCEMENT-DPP-HISTORY-DELETED":
		return dppHistoryShellError(id, "HISTORY-GET-DELETED historical version is deleted at the requested date")
	case "ENFORCEMENT-DPP-HISTORY-ABSENT":
		return dppHistoryShellError(id, "HISTORY-GET-NOTFOUND no historical version found")
	case "ENFORCEMENT-DPP-HISTORY-SHELL-ID":
		return common.NewErrNotFound("DPP-RESOLVE-AASID resolved AAS ID does not match requested ID '" + id + "'")
	case "ENFORCEMENT-DPP-HISTORY-METADATA":
		return common.NewErrNotFound("DPP-RESOLVE-METADATA DppMetadata for DPP ID '" + id + "' not found on AAS '" + id + "'")
	case "ENFORCEMENT-DPP-HISTORY-MEMBER":
		return fmt.Errorf("DPP-RESOLVE-GETSUBMODEL get submodel %s: %w", pg.Detail, common.NewErrNotFound("HISTORY-GET-NOTFOUND no historical version found"))
	case "ENFORCEMENT-DPP-HISTORY-MEMBER-DELETED":
		return fmt.Errorf("DPP-RESOLVE-GETSUBMODEL get submodel %s: %w", pg.Detail, common.NewErrNotFound("HISTORY-GET-DELETED historical version is deleted at the requested date"))
	default:
		return common.NewErrNotFound("DPP-READDATE-NOTFOUND no historical version found")
	}
}

func dppHistoryShellError(id, message string) error {
	return fmt.Errorf("DPP-RESOLVE-GETAAS get AAS %s: %w", id, common.NewErrNotFound(message))
}
