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
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const dppProductPrefix = "/v1/dppsByProductId/"
const dppResourcePrefix = "/v1/dpps/"

var (
	productPathEncoder = strings.NewReplacer("%", "%25", "/", "%2F")
	productPathDecoder = strings.NewReplacer("%2F", "/", "%25", "%")
)

// OpenDPPReader opens the dedicated login for the file-pinned product identifier lookup.
func OpenDPPReader(ctx context.Context, cfg *common.Config) (*Reader, error) {
	return openReaderLogin(ctx, cfg, "dppapiservice", "RLS_PV_DPP_READER_DSN", "RLS_PV_DPP_READER_BINDING_KEY_FILE", common.OpenDPPReadPool)
}

func dppReadTarget(path string) (string, string, error) {
	suffix, resource := strings.CutPrefix(path, dppResourcePrefix)
	var element string
	if resource {
		suffix, element, _ = strings.Cut(suffix, "/elements/")
	} else {
		var ok bool
		suffix, ok = strings.CutPrefix(path, dppProductPrefix)
		if !ok {
			return "", "", fmt.Errorf("DBPOLICY-DPP-PATH invalid GET route")
		}
	}
	if suffix == "" || strings.Contains(suffix, "/") || strings.Contains(element, "/") {
		return "", "", fmt.Errorf("DBPOLICY-DPP-PATH invalid resource identifier")
	}
	return productPathDecoder.Replace(suffix), productPathDecoder.Replace(element), nil
}

// HasDPPReadGrant checks the route-specific relationship before the public router reads request parameters.
func (r *Reader) HasDPPReadGrant(ctx context.Context, primary *sql.DB, revision int64) (bool, error) {
	var allowed bool
	op, ok := auth.OperationFromContext(ctx)
	if !ok {
		return false, fmt.Errorf("DBPOLICY-DPP-OPERATION signed route required")
	}
	request := requestEnvelope{Method: op.Method, Path: op.Path, DPPRevision: revision}
	if op.Method == http.MethodGet {
		var err error
		request.Identifier, request.ElementPath, err = dppReadTarget(op.Path)
		if err != nil {
			return false, err
		}
	}
	err := r.signedRead(ctx, primary, request, func(tx *sql.Tx, body, signature string) error {
		q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.dpp_product_admission", body, signature)).Prepared(true).ToSQL()
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
	})
	if err != nil {
		return false, fmt.Errorf("DBPOLICY-DPP-ADMISSION: %w", err)
	}
	return allowed, nil
}

// ReadDPPProductIDs filters and paginates DPP identifiers under the signed file revision.
func (r *Reader) ReadDPPProductIDs(ctx context.Context, primary *sql.DB, revision int64, products []string, limit int32, cursor string) ([]string, string, error) {
	ids := []string{}
	request := requestEnvelope{Method: "POST", Path: "/v1/dppsByProductIds", DPPRevision: revision, ProductIDs: products, Limit: limit, Cursor: cursor}
	err := r.signedRead(ctx, primary, request, func(tx *sql.Tx, body, signature string) error {
		q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.dpp_ids_by_product_ids", body, signature)).Prepared(true).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-DPP-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		if dppReadDenied(err) {
			return nil, "", common.NewErrDenied("DPP-READIDS-DENIED access denied")
		}
		return nil, "", common.NewErrServiceUnavailable("DPP-READIDS-PROTECTED database authorization unavailable")
	}
	if len(ids) > int(limit) {
		ids = ids[:limit]
		return ids, ids[len(ids)-1], nil
	}
	return ids, "", nil
}

// ReadDPPByProductID reads a file-pinned passport in its requested representation.
func (r *Reader) ReadDPPByProductID(ctx context.Context, primary *sql.DB, revision int64, product, representation string, format DPPCurrentSectionFormatter) (int, json.RawMessage, error) {
	var projection dppPassportProjection
	var missing sql.NullString
	var count int
	path := dppProductPrefix + productPathEncoder.Replace(product)
	request := requestEnvelope{Method: "GET", Path: path, Identifier: product, DPPRevision: revision, DPPRepresentation: representation}
	err := r.signedRead(ctx, primary, request, func(tx *sql.Tx, body, signature string) error {
		query := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.dpp_by_product_id", body, signature))
		return projection.read(ctx, tx, query, representation, format, &count, &missing, &projection.document, &projection.typed)
	})
	if err != nil {
		if dppReadDenied(err) {
			return http.StatusForbidden, nil, common.NewErrDenied("DPP-READBYPRODUCT-DENIED access denied")
		}
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYPRODUCT-PROTECTED database authorization unavailable")
	}
	switch {
	case count == 0:
		return http.StatusNotFound, nil, fmt.Errorf("DPP-READBYPRODUCT-NOTFOUND no DPP for product %s", product)
	case count > 1:
		return http.StatusConflict, nil, fmt.Errorf("DPP-READBYPRODUCT-AMBIGUOUS multiple DPPs for product %s", product)
	case missing.Valid:
		return http.StatusNotFound, nil, fmt.Errorf("DPP-RESOLVE-GETSUBMODEL get submodel %s: %w", missing.String, common.NewErrNotFound(missing.String))
	case projection.document == nil:
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYPRODUCT-PROJECTION incomplete passport projection")
	default:
		document, err := projection.canonicalDocument()
		if err != nil {
			return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYPRODUCT-ENCODE invalid passport projection")
		}
		return http.StatusOK, document, nil
	}
}

// DPPCurrentSectionFormatter consumes authorized typed section rows inside the signed read.
type DPPCurrentSectionFormatter func(*sql.Rows, int, json.RawMessage, string) (json.RawMessage, error)

// ReadDPPByID reads one file-pinned passport and its composite validator from the same authorized snapshot.
func (r *Reader) ReadDPPByID(ctx context.Context, primary *sql.DB, revision int64, id, representation string, format DPPCurrentSectionFormatter) (int, json.RawMessage, error) {
	request := requestEnvelope{Method: http.MethodGet, Path: dppResourcePrefix + productPathEncoder.Replace(id), Identifier: id, DPPRevision: revision, DPPRepresentation: representation}
	var result currentDPPResult
	err := r.signedRead(ctx, primary, request, func(tx *sql.Tx, body, signature string) error {
		query := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.dpp_by_id", body, signature))
		return result.read(ctx, tx, query, representation, format, &result.shell, &result.member, &result.document, &result.validator, &result.typed)
	})
	if err != nil {
		if dppReadDenied(err) {
			return http.StatusForbidden, nil, common.NewErrDenied("DPP-READBYID-DENIED access denied")
		}
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYID-PROTECTED database authorization unavailable")
	}
	return result.response(ctx, id)
}

type currentDPPResult struct {
	dppPassportProjection
	shell             sql.NullBool
	member, validator sql.NullString
}

type dppPassportProjection struct {
	document []byte
	typed    sql.NullBool
}

func (projection *dppPassportProjection) read(ctx context.Context, tx *sql.Tx, query *goqu.SelectDataset, representation string, format DPPCurrentSectionFormatter, status ...any) error {
	statement, args, err := query.Order(goqu.C("owner_slot").Asc().NullsFirst(), goqu.C("ordinal").Asc().NullsFirst()).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("DPP-PROJECTION-QUERY: %w", err)
	}
	rows, err := tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if err = scanDPPProjectionStatus(rows, status); err != nil {
		return err
	}
	if projection.typed.Bool {
		if format == nil {
			return fmt.Errorf("DPP-PROJECTION-FORMAT authorized sections require a formatter")
		}
		projection.document, err = format(rows, len(status), projection.document, representation)
		return err
	}
	if rows.Next() {
		return fmt.Errorf("DPP-PROJECTION-SHAPE unexpected passport row")
	}
	return rows.Err()
}

func scanDPPProjectionStatus(rows *sql.Rows, status []any) error {
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return fmt.Errorf("DPP-PROJECTION-RESULT missing passport status")
	}
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	var unused any
	for range len(columns) - len(status) {
		status = append(status, &unused)
	}
	return rows.Scan(status...)
}

func (result *currentDPPResult) response(ctx context.Context, id string) (int, json.RawMessage, error) {
	switch {
	case !result.shell.Bool:
		return http.StatusNotFound, nil, fmt.Errorf("DPP-RESOLVE-GETAAS get AAS %s: %w", id, common.NewErrNotFound("AASREPO-GETAASBYID-AASNOTFOUND Asset Administration Shell with ID '"+id+"' not found"))
	case result.member.Valid:
		return http.StatusNotFound, nil, fmt.Errorf("DPP-RESOLVE-GETSUBMODEL get submodel %s: %w", result.member.String, common.NewErrNotFound(result.member.String))
	case result.document == nil:
		return http.StatusNotFound, nil, common.NewErrNotFound("DPP-RESOLVE-METADATA DppMetadata for DPP ID '" + id + "' not found on AAS '" + id + "'")
	case !result.validator.Valid || result.validator.String == "":
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYID-VALIDATOR incomplete composite validator")
	}
	document, err := result.canonicalDocument()
	if err != nil {
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READBYID-ENCODE invalid passport projection")
	}
	conditional.ObserveCompositeValidator(ctx, conditional.Ref(conditional.KindDPP, id), result.validator.String)
	return http.StatusOK, document, nil
}

func (projection *dppPassportProjection) canonicalDocument() (json.RawMessage, error) {
	if projection.typed.Bool {
		return projection.document, nil
	}
	return canonicalDPPDocument(projection.document)
}

// ReadDPPElement projects the authorized top-level Property in the bound DPP snapshot.
func (r *Reader) ReadDPPElement(ctx context.Context, primary *sql.DB, revision int64, id, element, representation string) (int, json.RawMessage, error) {
	req := requestEnvelope{Method: http.MethodGet, Path: dppResourcePrefix + productPathEncoder.Replace(id) + "/elements/" + productPathEncoder.Replace(element),
		Identifier: id, ElementPath: element, DPPRepresentation: representation, DPPRevision: revision}
	var document json.RawMessage
	var validator string
	err := r.signedRead(ctx, primary, req, func(tx *sql.Tx, body, signature string) error {
		q, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.dpp_read_element", body, signature)).Select("document", "validator").Prepared(true).ToSQL()
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&document, &validator)
	})
	if err != nil {
		return dppElementReadError(id, err)
	}
	if representation == "full" {
		document, err = canonicalDPPDocument(document)
	} else {
		document, err = canonicalDPPReadScalar(document)
	}
	if err != nil || validator == "" {
		return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READELEMENT-RESULT invalid element projection")
	}
	conditional.ObserveCompositeValidator(ctx, conditional.Ref(conditional.KindDPP, id), validator)
	return http.StatusOK, document, nil
}

func dppElementReadError(id string, err error) (int, json.RawMessage, error) {
	if dppReadDenied(err) {
		return http.StatusForbidden, nil, common.NewErrDenied("DPP-READELEMENT-DENIED access denied")
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if missing := dppMissingError(id, pg); missing != nil {
			return http.StatusNotFound, nil, missing
		}
	}
	return http.StatusServiceUnavailable, nil, common.NewErrServiceUnavailable("DPP-READELEMENT-PROTECTED database authorization unavailable")
}

func dppMissingError(id string, pg *pgconn.PgError) error {
	if pg.Code != "P0002" {
		return nil
	}
	switch pg.Message {
	case "ENFORCEMENT-DPP-PATCHSHELL", "ENFORCEMENT-DPP-ELEMENT-SHELL":
		return fmt.Errorf("DPP-RESOLVE-GETAAS get AAS %s: %w", id, common.NewErrNotFound("AASREPO-GETAASBYID-AASNOTFOUND Asset Administration Shell with ID '"+id+"' not found"))
	case "ENFORCEMENT-DPP-ELEMENT-SUBMODEL":
		return fmt.Errorf("DPP-RESOLVE-GETSUBMODEL get submodel %s: %w", pg.Detail, common.NewErrNotFound(pg.Detail))
	case "ENFORCEMENT-DPP-ELEMENT-METADATA":
		return common.NewErrNotFound("DPP-RESOLVE-METADATA DppMetadata for DPP ID '" + id + "' not found on AAS '" + id + "'")
	case "ENFORCEMENT-DPP-ELEMENT-SECTION":
		return fmt.Errorf("DPP-ELEMPATH-NOTFOUND content section %s not found", pg.Detail)
	case "ENFORCEMENT-DPP-ELEMENT-MISSING":
		return common.NewErrNotFound("SubmodelElement with idShort or path '" + pg.Detail + "' not found in submodel '" + pg.Hint + "'")
	}
	return nil
}

func canonicalDPPReadScalar(doc json.RawMessage) (json.RawMessage, error) {
	var value any
	if err := common.DecodeJSONPreservingNumbers(doc, &value); err != nil {
		return nil, fmt.Errorf("DPP-READSCALAR-DECODE malformed projection: %w", err)
	}
	switch value.(type) {
	case nil:
		return nil, nil
	case bool, string, json.Number:
		return json.Marshal(value)
	default:
		return nil, errors.New("DPP-READSCALAR-SHAPE invalid scalar projection")
	}
}

func canonicalDPPScalar(doc json.RawMessage) (json.RawMessage, error) {
	if bytes.Equal(doc, []byte("null")) {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(doc, &value); err != nil {
		return nil, fmt.Errorf("DPP-ELEMENT-RESPONSE invalid compressed string: %w", err)
	}
	return json.Marshal(value)
}

// Each fixed operation independently validates the complete bound JSON.
func dppReadDenied(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "42501" && pg.Message == "ENFORCEMENT-DPP-DENIED"
}

// canonicalDPPDocument preserves encoding/json map order for both the passport and
// its selected string section, including the bytes used for representation ETags.
func canonicalDPPDocument(document []byte) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(document, &fields); err != nil {
		return nil, fmt.Errorf("DPP-PROJECTION-DECODE decode passport: %w", err)
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("DPP-PROJECTION-EMPTY empty authorized passport")
	}
	for name, raw := range fields {
		if len(raw) > 0 && raw[0] == '{' {
			var properties map[string]string
			if err := json.Unmarshal(raw, &properties); err != nil {
				return nil, fmt.Errorf("DPP-PROJECTION-SECTION decode selected string properties: %w", err)
			}
			value, err := json.Marshal(properties)
			if err != nil {
				return nil, fmt.Errorf("DPP-PROJECTION-FIELDS serialize selected string properties: %w", err)
			}
			fields[name] = value
		}
	}
	return json.Marshal(fields)
}
