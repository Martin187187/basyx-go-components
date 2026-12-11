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
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
)

// Reader executes fixed read operations as a dedicated PostgreSQL login.
type Reader struct {
	*payloadLogin
	standby bool
}

// Writer executes fixed write operations as a separately authorized login.
type Writer struct{ *payloadLogin }

type payloadLogin struct {
	db           *sql.DB
	key          []byte
	scope        string
	rebacEnabled bool
	claims       rebac.ClaimNames
}

type openPayloadPool func(context.Context, common.PostgresConfig, string, string, string) (*sql.DB, error)

// OpenReader opens the restricted reader when its credentials are configured.
func OpenReader(ctx context.Context, cfg *common.Config, service string) (*Reader, error) {
	return openReaderLogin(ctx, cfg, service, "RLS_PV_PROTECTED_READER_DSN", "RLS_PV_BINDING_KEY_FILE", common.OpenProtectedReadPool)
}

func openReaderLogin(ctx context.Context, cfg *common.Config, service, dsnVar, keyVar string, open openPayloadPool) (*Reader, error) {
	login, err := openLogin(ctx, cfg, service, dsnVar, keyVar, open)
	if err != nil || login == nil {
		return nil, err
	}
	standby, err := poolStandbyMode(ctx, login.db)
	if err != nil {
		_ = login.Close()
		return nil, err
	}
	return &Reader{payloadLogin: login, standby: standby}, nil
}

// OpenWriter opens the restricted writer when its credentials are configured.
func OpenWriter(ctx context.Context, cfg *common.Config, service string) (*Writer, error) {
	login, err := openLogin(ctx, cfg, service, "RLS_PV_PROTECTED_WRITER_DSN", "RLS_PV_WRITER_BINDING_KEY_FILE", common.OpenProtectedWritePool)
	if err != nil || login == nil {
		return nil, err
	}
	return &Writer{login}, nil
}

// OpenRecorder opens the dedicated receipt and snapshot connection when configured.
func OpenRecorder(ctx context.Context, cfg *common.Config, service string) (*Writer, error) {
	login, err := openLogin(ctx, cfg, service, "RLS_PV_RECORDER_DSN", "RLS_PV_RECORDER_BINDING_KEY_FILE", common.OpenRecorderPool)
	if err != nil || login == nil {
		return nil, err
	}
	return &Writer{login}, nil
}

func openLogin(ctx context.Context, cfg *common.Config, service, dsnVariable, keyVariable string, open openPayloadPool) (*payloadLogin, error) {
	dsn := strings.TrimSpace(os.Getenv(dsnVariable))
	keyPath := strings.TrimSpace(os.Getenv(keyVariable))
	if !cfg.PolicyEnforcementEnabled || dsn == "" && keyPath == "" {
		return nil, nil
	}
	if dsn == "" || keyPath == "" {
		return nil, fmt.Errorf("DBPOLICY-LOGIN-SETTINGS %s and %s are required together", dsnVariable, keyVariable)
	}
	// #nosec G304 G703 -- deployment-supplied path to a read-only signing key.
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-LOGIN-KEYFILE cannot read request signing key")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != sha256.Size {
		return nil, fmt.Errorf("DBPOLICY-LOGIN-KEY expected a 32-byte hexadecimal signing key")
	}
	scope, err := common.ConfiguredPolicyScope(cfg, service)
	if err != nil {
		return nil, err
	}
	db, err := open(ctx, cfg.Postgres, dsn, service, scope)
	if err != nil {
		return nil, err
	}
	return &payloadLogin{db: db, key: key, scope: scope, rebacEnabled: cfg.ReBAC.Enabled, claims: rebac.ClaimNames{Subject: cfg.ReBAC.SubjectClaim, Groups: cfg.ReBAC.GroupClaim}}, nil
}

// Close releases the payload login's connections and metrics.
func (login *payloadLogin) Close() error {
	return (&common.PostgresPools{Writer: login.db}).Close()
}

// ReadElement binds an addressed GET to a single authorized snapshot.
func (r *Reader) ReadElement(ctx context.Context, primary *sql.DB, identifier, elementPath, level string, read func(*sql.Tx) error) error {
	op, ok := auth.OperationFromContext(ctx)
	if bound, linked := ctx.Value(linkedElementTransactionKey{}).(*linkedElementTransaction); linked {
		if !ok || op.Method != bound.request.Method || op.Path != bound.request.Path || bound.reader != r ||
			identifier != bound.request.Identifier || elementPath != bound.request.ElementPath || (level == "core") != bound.request.CoreOnly {
			return fmt.Errorf("DBPOLICY-LINKEDELEMENT-BIND verified linked snapshot and element target required")
		}
		err := read(bound.tx)
		bound.projectionFailed = err != nil
		return err
	}
	root, _, addressed := strings.Cut(op.Path, "/submodel-elements/")
	if !ok || !addressed || !common.MatchesResourcePath(root, "/submodels/", identifier, "") ||
		!auth.IsProtectedElementRead(root+"/submodel-elements/"+elementPath, op.Path) {
		return fmt.Errorf("DBPOLICY-READ-ELEMENT verified element target and representation required")
	}
	request := requestEnvelope{Method: "GET", Path: op.Path, Identifier: identifier, ElementPath: elementPath, CoreOnly: level == "core"}
	required, deferred := op.RelationshipRequirement()
	if !deferred {
		return r.read(ctx, primary, request, read)
	}
	request.RequireRelationship = required
	started := false
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		started = true
		return read(tx)
	})
	if err != nil && !started {
		return fmt.Errorf("%w: %w", auth.ErrReBACUnavailable, err)
	}
	return err
}

// ObserveRootReference binds a reference read and its validator to one scoped resource and snapshot.
func (r *Reader) ObserveRootReference(ctx context.Context, primary *sql.DB, ref conditional.ResourceRef) error {
	var prefix, operation string
	switch ref.Kind {
	case conditional.KindSubmodel:
		prefix, operation = "/submodels/", "basyx_enforcement.read_submodel_reference"
	case conditional.KindAAS:
		prefix, operation = "/shells/", "basyx_enforcement.read_shell_reference"
	default:
		return fmt.Errorf("DBPOLICY-ROOTREFERENCE-KIND unsupported resource kind")
	}
	var revision int64
	err := r.readRoot(ctx, primary, ref.Identifier, prefix, "/$reference", func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func(operation)).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-ROOTREFERENCE-BUILD: %w", err)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&revision)
	})
	if err == nil {
		conditional.ObserveRevision(ctx, ref, revision)
	}
	return err
}

func (r *Reader) readRoot(ctx context.Context, primary *sql.DB, id, prefix, suffix string, read func(*sql.Tx) error) error {
	return r.readRootRequest(ctx, primary, requestEnvelope{Identifier: id}, prefix, suffix, read)
}

func (r *Reader) readRootRequest(ctx context.Context, primary *sql.DB, req requestEnvelope, prefix, suffix string, read func(*sql.Tx) error) error {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, prefix, req.Identifier, suffix) {
		return fmt.Errorf("DBPOLICY-READ-ROOT verified resource target and representation required")
	}
	req.Method, req.Path = "GET", op.Path
	return r.read(ctx, primary, req, read)
}

// ReadSubmodel binds a full or value-only root read and its signed representation modifiers.
func (r *Reader) ReadSubmodel(ctx context.Context, primary *sql.DB, id, level string, includeBlob, valueOnly bool, read func(*sql.Tx) error) error {
	suffix := ""
	if valueOnly {
		suffix = "/$value"
	} else if level == "deep" && includeBlob {
		// Both JWS operations sign a representation from the same authorized full read.
		operation, _ := auth.OperationFromContext(ctx)
		for _, signedSuffix := range []string{"/$signed", "/$value/$signed"} {
			if common.MatchesResourcePath(operation.Path, "/submodels/", id, signedSuffix) {
				suffix = signedSuffix
				break
			}
		}
	}
	req := requestEnvelope{Identifier: id, CoreOnly: level == "core", WithBlobValue: includeBlob}
	return r.readRootRequest(ctx, primary, req, "/submodels/", suffix, read)
}

// ReadAddressedPaths binds depth and pagination to the exact public path representation.
func (r *Reader) ReadAddressedPaths(ctx context.Context, primary *sql.DB, id, level, cursor string, pageLimit *int, read func(*sql.Tx) error) error {
	req := requestEnvelope{Identifier: id, CoreOnly: level == "core", Cursor: cursor}
	suffix := "/$path"
	if pageLimit != nil {
		if *pageLimit < 0 || *pageLimit > math.MaxInt32 {
			return common.NewErrBadRequest("DBPOLICY-PATHS-LIMIT unsupported element path limit")
		}
		req.Limit = int32(*pageLimit)
		suffix = "/submodel-elements/$path"
	}
	return r.readRootRequest(ctx, primary, req, "/submodels/", suffix, read)
}

// ReadTopElementPage binds a top-level page to its public representation and continuation.
func (r *Reader) ReadTopElementPage(ctx context.Context, primary *sql.DB, id, suffix, cursor string, limit int, read func(*sql.Tx) error) error {
	if suffix != "/submodel-elements/$metadata" && suffix != "/submodel-elements/$reference" {
		return common.NewErrBadRequest("DBPOLICY-TOPPAGE-REPRESENTATION unsupported element page")
	}
	return r.readTopElementPage(ctx, primary, requestEnvelope{Identifier: id, Cursor: cursor}, suffix, limit, read)
}

// ReadTopElementFullPage binds one full element page and its extent and depth.
func (r *Reader) ReadTopElementFullPage(ctx context.Context, primary *sql.DB, id, level, cursor string, limit int, withBlob bool, read func(*sql.Tx) error) error {
	req := requestEnvelope{Identifier: id, Cursor: cursor, CoreOnly: level == "core", WithBlobValue: withBlob}
	return r.readTopElementPage(ctx, primary, req, "/submodel-elements", limit, read)
}

// ReadTopElementValuePage binds a value-only page and its extent and depth.
func (r *Reader) ReadTopElementValuePage(ctx context.Context, primary *sql.DB, id, level, cursor string, limit int, withBlob bool, read func(*sql.Tx) error) error {
	req := requestEnvelope{Identifier: id, Cursor: cursor, CoreOnly: level == "core", WithBlobValue: withBlob}
	return r.readTopElementPage(ctx, primary, req, "/submodel-elements/$value", limit, read)
}

func (r *Reader) readTopElementPage(ctx context.Context, primary *sql.DB, req requestEnvelope, suffix string, limit int, read func(*sql.Tx) error) error {
	if limit < 1 || limit > math.MaxInt32 {
		return common.NewErrBadRequest("DBPOLICY-TOPPAGE-LIMIT invalid page limit")
	}
	req.Limit = int32(limit)
	return r.readRootRequest(ctx, primary, req, "/submodels/", suffix, read)
}

// ReadShellDescriptor returns the signed representation and revision observed in one read.
func (r *Reader) ReadShellDescriptor(ctx context.Context, primary *sql.DB, identifier string, includeCreatedAt bool) ([]byte, int64, error) {
	var document []byte
	var revision int64
	req := requestEnvelope{Identifier: identifier, DescriptorCreatedAt: includeCreatedAt}
	err := r.readRootRequest(ctx, primary, req, "/shell-descriptors/", "", func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_descriptor")).Select("document", "resource_revision").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-SHELLDESCRIPTOR-QUERY: %w", err)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&document, &revision)
	})
	return document, revision, err
}

// ReadShellDescriptorPage visits the visible documents in the bound registry collection.
func (r *Reader) ReadShellDescriptorPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, createdAt bool, createdAfter *time.Time, visit func([]byte) error) (string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	req := requestEnvelope{Method: "GET", Path: auth.ShellDescriptorCollection, Cursor: cursor, Limit: limit, DescriptorCreatedAt: createdAt, ShellDescriptorPage: true}
	req.AssetLookup, _ = ctx.Value(dtrDescriptorAssetLookupKey{}).(*AssetLookupSelection)
	if createdAfter != nil {
		req.DescriptorCreatedAfter = createdAfter.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	}
	return r.readDescriptorDocuments(ctx, primary, req, "basyx_enforcement.read_shell_descriptor_page", visit)
}

// ReadShellDescriptorQuery visits the guarded full-output descriptor query page.
func (r *Reader) ReadShellDescriptorQuery(ctx context.Context, primary *sql.DB, limit int32, cursor string, query grammar.Query, visit func([]byte) error) (string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	req := requestEnvelope{Method: http.MethodPost, Path: auth.ShellDescriptorQueryPattern, Cursor: cursor, Limit: limit, Query: &query}
	return r.readDescriptorDocuments(ctx, primary, req, "basyx_enforcement.read_shell_descriptor_query", visit)
}

type descriptorTimeFilters struct {
	CreatedFrom string `json:"createdFrom,omitempty"`
	UpdatedFrom string `json:"updatedFrom,omitempty"`
}

// ReadSubmodelDescriptorPage visits the visible global descriptors in a signed collection read.
func (r *Reader) ReadSubmodelDescriptorPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, createdFrom, updatedFrom time.Time, visit func([]byte) error) (string, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	cutoffs := descriptorTimeFilters{}
	if !createdFrom.IsZero() {
		cutoffs.CreatedFrom = createdFrom.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	}
	if !updatedFrom.IsZero() {
		cutoffs.UpdatedFrom = updatedFrom.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	}
	req := requestEnvelope{Method: http.MethodGet, Path: SubmodelDescriptorCollection, Cursor: cursor, Limit: limit, DescriptorTimeFilters: &cutoffs}
	return r.readDescriptorDocuments(ctx, primary, req, "basyx_enforcement.read_submodel_descriptor_page", visit)
}

func (r *Reader) readDescriptorDocuments(ctx context.Context, primary *sql.DB, req requestEnvelope, function string, visit func([]byte) error) (string, error) {
	var next string
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func(function)).Select("document", "next_cursor").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-DESCPAGE-QUERY: %w", err)
		}
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("DBPOLICY-DESCPAGE-READ: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var doc []byte
			var continuation sql.NullString
			if err := rows.Scan(&doc, &continuation); err != nil {
				return fmt.Errorf("DBPOLICY-DESCPAGE-SCAN: %w", err)
			}
			if continuation.Valid {
				next = continuation.String
				continue
			}
			if err := visit(doc); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	return next, err
}

// ReadSubmodelDescriptor binds a registry point operation to its verified public identifier.
func (r *Reader) ReadSubmodelDescriptor(ctx context.Context, primary *sql.DB, identifier string, read func(*sql.Tx) error) error {
	return r.readRoot(ctx, primary, identifier, "/submodel-descriptors/", "", read)
}

// ReadConceptDescription returns the scoped projection and its revision from the same snapshot.
func (r *Reader) ReadConceptDescription(ctx context.Context, primary *sql.DB, identifier string) ([]byte, []byte, int64, error) {
	var document, references []byte
	var revision int64
	err := r.readRoot(ctx, primary, identifier, "/concept-descriptions/", "", func(tx *sql.Tx) error {
		var err error
		document, references, revision, err = readConceptDescriptionProjection(ctx, tx)
		return err
	})
	return document, references, revision, err
}

func readConceptDescriptionProjection(ctx context.Context, tx *sql.Tx) (document, references []byte, revision int64, err error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_concept_description")).Select("document", "case_references", "resource_revision").ToSQL()
	if err != nil {
		return nil, nil, 0, fmt.Errorf("DBPOLICY-CDREAD-QUERY: %w", err)
	}
	err = tx.QueryRowContext(ctx, q, args...).Scan(&document, &references, &revision)
	return document, references, revision, err
}

// ReadShellReferencePage binds pagination to the signed request and returns visible reference identifiers.
func (r *Reader) ReadShellReferencePage(ctx context.Context, primary *sql.DB, id string, limit int32, cursor string) ([]string, string, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !common.MatchesResourcePath(op.Path, "/shells/", id, "/submodel-refs") {
		return nil, "", fmt.Errorf("DBPOLICY-SHELLREFPAGE-PATH expected Shell reference page")
	}
	request := requestEnvelope{Method: "GET", Path: op.Path, Identifier: id, Limit: limit, Cursor: cursor}
	var payload []byte
	var next sql.NullString
	var revision int64
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		q, args, e := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_shell_reference_page")).Select("identifiers", "next_cursor", "resource_revision").ToSQL()
		if e != nil {
			return fmt.Errorf("DBPOLICY-SHELLREFPAGE-BUILD: %w", e)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&payload, &next, &revision)
	})
	if err != nil {
		return nil, "", err
	}
	var ids []string
	if err = json.Unmarshal(payload, &ids); err != nil {
		return nil, "", fmt.Errorf("DBPOLICY-SHELLREFPAGE-RESULT: %w", err)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindAAS, id), revision)
	return ids, next.String, nil
}

// ReadSubmodelMetadata binds only the metadata representation of the authenticated root.
func (r *Reader) ReadSubmodelMetadata(ctx context.Context, primary *sql.DB, id string, read func(*sql.Tx) error) error {
	return r.readRoot(ctx, primary, id, "/submodels/", "/$metadata", read)
}

// HasPointReadGrant checks the relationship without returning a resource.
func (r *Reader) HasPointReadGrant(ctx context.Context, primary *sql.DB, id, path string) (bool, error) {
	var allowed bool
	check := func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.rebac_point_read")).ToSQL()
		if err == nil {
			err = tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
		}
		if err != nil {
			return fmt.Errorf("DBPOLICY-REBAC-POINTGRANT: %w", err)
		}
		return nil
	}
	var err error
	if path == "" {
		op, _ := auth.OperationFromContext(ctx)
		switch {
		case common.MatchesResourcePath(op.Path, "/lookup/shells/", id, ""):
			err = r.readRoot(ctx, primary, id, "/lookup/shells/", "", check)
		case common.MatchesResourcePath(op.Path, "/concept-descriptions/", id, ""):
			err = r.readRoot(ctx, primary, id, "/concept-descriptions/", "", check)
		case common.MatchesResourcePath(op.Path, "/shell-descriptors/", id, ""):
			err = r.readRoot(ctx, primary, id, "/shell-descriptors/", "", check)
		case common.MatchesResourcePath(op.Path, "/submodel-descriptors/", id, ""):
			err = r.readRoot(ctx, primary, id, "/submodel-descriptors/", "", check)
		case common.MatchesResourcePath(op.Path, "/shells/", id, ""):
			err = r.readRoot(ctx, primary, id, "/shells/", "", check)
		case common.MatchesResourcePath(op.Path, "/shells/", id, "/submodel-refs"):
			err = r.readRoot(ctx, primary, id, "/shells/", "/submodel-refs", check)
		case common.MatchesResourcePath(op.Path, "/shells/", id, "/asset-information"):
			err = r.readRoot(ctx, primary, id, "/shells/", "/asset-information", check)
		case common.MatchesResourcePath(op.Path, "/shells/", id, shellThumbnailSuffix):
			err = r.readRoot(ctx, primary, id, "/shells/", shellThumbnailSuffix, check)
		case common.MatchesResourcePath(op.Path, "/shells/", id, "/$reference"):
			err = r.readRoot(ctx, primary, id, "/shells/", "/$reference", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, ""):
			err = r.readRoot(ctx, primary, id, "/submodels/", "", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/$value"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/$value", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/$path"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/$path", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements/$reference"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/submodel-elements/$reference", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements/$metadata"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/submodel-elements/$metadata", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/submodel-elements", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements/$value"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/submodel-elements/$value", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/submodel-elements/$path"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/submodel-elements/$path", check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/$metadata"):
			err = r.ReadSubmodelMetadata(ctx, primary, id, check)
		case common.MatchesResourcePath(op.Path, "/submodels/", id, "/$reference"):
			err = r.readRoot(ctx, primary, id, "/submodels/", "/$reference", check)
		default:
			return false, fmt.Errorf("DBPOLICY-REBAC-ROOT unexpected root operation")
		}
	} else {
		err = r.ReadElement(ctx, primary, id, path, "deep", check)
	}
	return allowed, err
}

// ReadIdentifiers binds an exact repository query, page size and cursor to one authorized snapshot.
func (r *Reader) ReadIdentifiers(ctx context.Context, primary *sql.DB, route string, query grammar.Query, limit int32, cursor string) ([]string, string, error) {
	var operation, code string
	switch route {
	case "/query/submodels":
		operation, code = "basyx_enforcement.query_submodel_ids", "SMREPO"
	case "/query/shells":
		operation, code = "basyx_enforcement.query_shell_ids", "AASREPO"
	case auth.ShellDescriptorQueryPattern:
		operation, code = "basyx_enforcement.query_shell_descriptor_ids", "AASREG"
	case auth.SubmodelDescriptorQueryPattern:
		operation, code = "basyx_enforcement.query_submodel_descriptor_ids", "SMREG"
	case auth.ConceptDescriptionQueryPattern:
		operation, code = "basyx_enforcement.query_concept_description_ids", "CDREPO"
	default:
		return nil, "", fmt.Errorf("DBPOLICY-IDQUERY-ROUTE unsupported identifier page")
	}
	request := requestEnvelope{Method: "POST", Path: route, Query: &query, Limit: limit, Cursor: cursor}
	return r.readIdentifierPage(ctx, primary, request, operation, code)
}

func (r *Reader) readIdentifierPage(ctx context.Context, primary *sql.DB, request requestEnvelope, operation, code string) ([]string, string, error) {
	if request.Limit == 0 {
		request.Limit = common.DefaultPageLimit(ctx)
	}
	var ids []string
	var next string
	err := r.read(ctx, primary, request, func(tx *sql.Tx) error {
		querySQL, params, err := goqu.Dialect(common.Dialect).Select(goqu.Func(operation)).ToSQL()
		if err != nil {
			return common.NewInternalServerError(code + "-IDQUERY-BUILD " + err.Error())
		}
		rows, err := tx.QueryContext(ctx, querySQL, params...)
		if err != nil {
			return identifierPageError(code, err)
		}
		ids, next, err = common.ReadIdentifierPage(rows, request.Limit, code+"-IDQUERY-SCANROW", code+"-IDQUERY-ROWSERR")
		if err != nil {
			return identifierPageError(code, err)
		}
		return nil
	})
	return ids, next, err
}

func identifierPageError(code string, err error) error {
	if common.IsPostgresErrorCode(err, "0A000") {
		return common.NewErrServiceUnavailable(code + "-IDQUERY-UNQUALIFIED this query or policy is outside the protected identifier projection")
	}
	return common.NewInternalServerError(code + "-IDQUERY-READ " + err.Error())
}

// HasPropertyPointUpdateGrant evaluates scoped admission for a signed Property value route.
func (w *Writer) HasPropertyPointUpdateGrant(ctx context.Context) (bool, error) {
	req, ok := propertyPointUpdateRequest(ctx)
	if !ok {
		return false, nil
	}
	return w.hasMutationGrant(ctx, req, "basyx_enforcement.property_point_update_admission")
}

func propertyPointUpdateRequest(ctx context.Context) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return requestEnvelope{}, false
	}
	if strings.HasPrefix(op.Path, ShellCollection+"/") {
		return linkedPropertyPointRequest(ctx)
	}
	address, ok := strings.CutPrefix(op.Path, SubmodelCollection+"/")
	if !ok {
		return requestEnvelope{}, false
	}
	token, suffix, ok := strings.Cut(address, "/submodel-elements/")
	if !ok {
		return requestEnvelope{}, false
	}
	element, ok := strings.CutSuffix(suffix, "/$value")
	if !ok || !common.IsConcreteIDShortPath(element) {
		return requestEnvelope{}, false
	}
	id, err := common.DecodeAPIIdentifier(token)
	if err != nil || !matchesPropertyValuePath(op.Path, id, element) {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: id, ElementPath: element}, true
}

// BeginPropertyUpdate binds a transaction to the submitted value, authenticated user and addressed Property.
func (w *Writer) BeginPropertyUpdate(ctx context.Context, identifier, elementPath string, raw json.RawMessage) (*sql.Tx, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodPatch {
		return nil, fmt.Errorf("DBPOLICY-PATCH-TARGET verified Property value target required")
	}
	request, linked := linkedPropertyPointRequest(ctx)
	if !linked {
		if !matchesPropertyValuePath(op.Path, identifier, elementPath) {
			return nil, fmt.Errorf("DBPOLICY-PATCH-TARGET verified Property value target required")
		}
		request = requestEnvelope{Method: op.Method, Path: op.Path, Identifier: identifier, ElementPath: elementPath}
	}
	if request.Identifier != identifier || request.ElementPath != elementPath {
		return nil, fmt.Errorf("DBPOLICY-PATCH-TARGET verified Property value target required")
	}
	hash := sha256.Sum256(raw)
	request.MutationHash = hex.EncodeToString(hash[:])
	request.WriteCondition = conditional.WriteValidatorSet(ctx)
	return w.beginOperation(ctx, request, nil)
}

func matchesPropertyValuePath(path, identifier, elementPath string) bool {
	return common.MatchesResourcePath(path, "/submodels/", identifier, "/submodel-elements/"+elementPath+"/$value")
}

func (login *payloadLogin) beginOperation(ctx context.Context, request requestEnvelope, options *sql.TxOptions) (*sql.Tx, error) {
	if err := login.authorizeEnvelope(ctx, &request); err != nil {
		return nil, err
	}
	return login.beginBound(ctx, request, options)
}

func (login *payloadLogin) beginBound(ctx context.Context, request requestEnvelope, options *sql.TxOptions) (*sql.Tx, error) {
	tx, err := login.db.BeginTx(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-LOGIN-BEGIN: %w", err)
	}
	if err := bind(ctx, tx, login.key, request); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (login *payloadLogin) authorizeEnvelope(ctx context.Context, request *requestEnvelope) error {
	op, ok := auth.OperationFromContext(ctx)
	claims := auth.ClaimsFromContext(ctx)
	if !ok || op.Method != request.Method || op.Path != request.Path || claims == nil {
		return fmt.Errorf("DBPOLICY-LOGIN-IDENTITY verified route and target required")
	}
	request.Scope, request.Claims = login.scope, claims
	request.SubjectKeys = []string{}
	if login.rebacEnabled && auth.IsAuthenticated(ctx) {
		if principal, found := rebac.PrincipalFromClaims(claims, login.claims); found {
			request.SubjectKeys = principal.SubjectKeys()
			if request.assignsCreator() {
				request.Creator = &creatorIdentity{Issuer: principal.Issuer, Subject: principal.Subject}
			}
		}
	}
	return nil
}

// SubmodelPageOptions holds the selectors and representation modifiers for a full collection read.
type SubmodelPageOptions struct {
	IDShort       string
	SemanticID    types.IReference
	Level         string
	WithBlobValue bool
	CreatedFrom   time.Time
	UpdatedFrom   time.Time
}

type submodelPageSelection struct {
	CreatedCutoff string         `json:"createdCutoff,omitempty"`
	UpdatedCutoff string         `json:"updatedCutoff,omitempty"`
	SemanticID    map[string]any `json:"semanticId,omitempty"`
	Level         string         `json:"level,omitempty"`
	ShortName     string         `json:"idShort,omitempty"`
	PathCursor    string         `json:"pathCursor,omitempty"`
	Created       time.Time      `json:"createdFrom,omitzero"`
	Updated       time.Time      `json:"updatedFrom,omitzero"`
}

// ReadSubmodelPage signs the collection selectors for its combined fixed projection.
func (r *Reader) ReadSubmodelPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, options SubmodelPageOptions, read func(*sql.Tx, string, string) error) error {
	req, err := submodelCollectionRequest(ctx, "/submodels", limit, cursor, options)
	if err != nil {
		return err
	}
	return r.signedRead(ctx, primary, req, read)
}

// ReadSubmodelFullQuery binds the exact query to the full page database projection.
func (r *Reader) ReadSubmodelFullQuery(ctx context.Context, primary *sql.DB, limit int32, cursor string, query grammar.Query, read func(*sql.Tx, string, string) error) error {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	req := requestEnvelope{Method: "POST", Path: "/query/submodels", Limit: limit, Cursor: cursor, Query: &query}
	return r.signedRead(ctx, primary, req, read)
}

// ReadSubmodelValuePage binds a value-only request to its fixed database operation.
func (r *Reader) ReadSubmodelValuePage(ctx context.Context, primary *sql.DB, limit int32, cursor string, options SubmodelPageOptions, read func(*sql.Tx) error) error {
	req, err := submodelCollectionRequest(ctx, "/submodels/$value", limit, cursor, options)
	if err != nil {
		return err
	}
	return r.read(ctx, primary, req, read)
}

func submodelCollectionRequest(ctx context.Context, path string, limit int32, cursor string, options SubmodelPageOptions) (requestEnvelope, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	selection := submodelPageSelection{Level: options.Level, ShortName: options.IDShort, Created: options.CreatedFrom.UTC(), Updated: options.UpdatedFrom.UTC()}
	req, err := submodelPageRequest(path, limit, cursor, selection, options.SemanticID)
	req.WithBlobValue = options.WithBlobValue
	return req, err
}

// ReadSubmodelMetadataPage binds just the selectors accepted by the metadata collection route.
func (r *Reader) ReadSubmodelMetadataPage(ctx context.Context, primary *sql.DB, limit int32, cursor, shortName string, semantic types.IReference, read func(*sql.Tx) error) error {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	req, err := submodelPageRequest("/submodels/$metadata", limit, cursor, submodelPageSelection{ShortName: shortName}, semantic)
	if err != nil {
		return err
	}
	return r.read(ctx, primary, req, read)
}

// ReadSubmodelPaths binds the flattened path cursor and both root selectors to a single path projection.
func (r *Reader) ReadSubmodelPaths(ctx context.Context, primary *sql.DB, limit int32, root, path string, options SubmodelPageOptions, read func(*sql.Tx) error) error {
	selection := submodelPageSelection{Level: options.Level, ShortName: options.IDShort, PathCursor: path}
	req, err := submodelPageRequest("/submodels/$path", limit, root, selection, options.SemanticID)
	if err != nil {
		return err
	}
	return r.read(ctx, primary, req, read)
}

// ReadSubmodelReferences returns only identifiers and the authorized lookahead of the signed reference list.
func (r *Reader) ReadSubmodelReferences(ctx context.Context, primary *sql.DB, limit int32, cursor, shortName string, semantic types.IReference) ([]string, string, error) {
	req, err := submodelPageRequest("/submodels/$reference", limit, cursor, submodelPageSelection{ShortName: shortName}, semantic)
	if err != nil {
		return nil, "", err
	}
	return r.readIdentifierPage(ctx, primary, req, "basyx_enforcement.read_submodel_references", "SMREPO")
}

func submodelPageRequest(path string, limit int32, cursor string, selection submodelPageSelection, semantic types.IReference) (requestEnvelope, error) {
	if semantic != nil {
		value, err := jsonization.ToJsonable(semantic)
		if err != nil {
			return requestEnvelope{}, fmt.Errorf("DBPOLICY-SUBMODELPAGE-SEMANTIC: %w", err)
		}
		selection.SemanticID = value
	}
	return requestEnvelope{Method: "GET", Path: path, Limit: limit, Cursor: cursor, FullPage: &selection}, nil
}

type requestEnvelope struct {
	RetainedEvents          *eventfeed.RetainedSelection      `json:"retainedEvents,omitempty"`
	SerializationFiles      bool                              `json:"serializationFiles,omitempty"`
	SerializationAttachment string                            `json:"serializationAttachment,omitempty"`
	SerializationMember     string                            `json:"serializationMember,omitempty"`
	PackageUploadMaximum    int64                             `json:"packageUploadMaximum,omitempty"`
	FileUploadMaximum       int64                             `json:"fileUploadMaximum,omitempty"`
	ThumbnailUploadMaximum  int64                             `json:"thumbnailUploadMaximum,omitempty"`
	PackageAASID            string                            `json:"packageAasId,omitempty"`
	DescriptorJob           *descriptorJobCommand             `json:"descriptorJob,omitempty"`
	PolicyDefinitionKind    string                            `json:"policyDefinitionKind,omitempty"`
	DiscoveryAppend         bool                              `json:"discoveryAppend,omitempty"`
	PolicyDefinitionName    string                            `json:"policyDefinitionName,omitempty"`
	AssetLookup             *AssetLookupSelection             `json:"assetLookup,omitempty"`
	ShellDescriptorPage     bool                              `json:"shellDescriptorPage,omitempty"`
	DescriptorTimeFilters   *descriptorTimeFilters            `json:"descriptorTimeFilters,omitempty"`
	ConceptPage             *ConceptPageSelection             `json:"conceptPage,omitempty"`
	ProposedIDShort         *string                           `json:"proposedIDShort,omitempty"`
	DescriptorCreate        *shellDescriptorCreateProfile     `json:"descriptorCreate,omitempty"`
	DescriptorDelete        *bool                             `json:"descriptorDelete,omitempty"`
	DescriptorCreatedAt     bool                              `json:"descriptorCreatedAt,omitempty"`
	DescriptorCreatedAfter  string                            `json:"descriptorCreatedAfter,omitempty"`
	WithBlobValue           bool                              `json:"withBlobValue,omitempty"`
	FullPage                *submodelPageSelection            `json:"fullPage,omitempty"`
	ShellList               *shellListSelection               `json:"shellList,omitempty"`
	Creator                 *creatorIdentity                  `json:"creator,omitempty"`
	DPPRepresentation       string                            `json:"dppRepresentation,omitempty"`
	WriteCondition          *conditional.ExistingValidatorSet `json:"writeCondition,omitempty"`
	MissingWriteCondition   *conditional.ExistingValidatorSet `json:"missingWriteCondition,omitempty"`
	DPPCondition            *conditional.ExistingValidatorSet `json:"dppCondition,omitempty"`
	DPPMutationTimeNS       int64                             `json:"dppMutationTimeNs,omitempty"`
	DPPCreateValidation     string                            `json:"dppCreateValidation,omitempty"`
	DPPRevision             int64                             `json:"dppRevision,omitempty"`
	ShellHistoryAt          string                            `json:"shellHistoryAt,omitempty"`
	SubmodelHistoryAt       string                            `json:"submodelHistoryAt,omitempty"`
	DPPHistoryAt            string                            `json:"dppHistoryAt,omitempty"`
	ProductIDs              []string                          `json:"productIDs,omitempty"`
	PolicyAudit             *policyAudit                      `json:"policyAudit,omitempty"`
	RequireRelationship     bool                              `json:"requireRelationship,omitempty"`
	Management              *rebac.ManagementIntent           `json:"management,omitempty"`
	RecordingProfile        string                            `json:"recordingProfile,omitempty"`
	Fence                   json.RawMessage                   `json:"fence,omitempty"`
	CoreOnly                bool                              `json:"coreOnly,omitempty"`
	Query                   *grammar.Query                    `json:"query,omitempty"`
	Limit                   int32                             `json:"limit,omitempty"`
	Cursor                  string                            `json:"cursor,omitempty"`
	Scope                   string                            `json:"scope"`
	Method                  string                            `json:"method"`
	Path                    string                            `json:"path"`
	Identifier              string                            `json:"identifier"`
	LinkedExtent            string                            `json:"linkedExtent,omitempty"`
	LinkedPathLevel         string                            `json:"linkedPathLevel,omitempty"`
	ShellIdentifier         string                            `json:"shellIdentifier,omitempty"`
	ElementPath             string                            `json:"elementPath"`
	Claims                  auth.Claims                       `json:"claims"`
	SubjectKeys             []string                          `json:"subjectKeys"`
	Challenge               string                            `json:"challenge"`
	AttemptID               string                            `json:"attemptID,omitempty"`
	IntentHash              string                            `json:"intentHash,omitempty"`
	MutationHash            string                            `json:"mutationHash,omitempty"`
}

func signedRequest(ctx context.Context, tx *sql.Tx, key []byte, request requestEnvelope) (string, string, error) {
	d := goqu.Dialect("postgres")
	q, args, err := d.Select(goqu.Func("basyx_enforcement.request_challenge")).ToSQL()
	if err == nil {
		err = tx.QueryRowContext(ctx, q, args...).Scan(&request.Challenge)
	}
	if err != nil {
		return "", "", fmt.Errorf("DBPOLICY-BIND-CHALLENGE: %w", err)
	}
	body, err := json.Marshal(request)
	if err != nil {
		return "", "", fmt.Errorf("DBPOLICY-BIND-ENCODE: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	return string(body), hex.EncodeToString(mac.Sum(nil)), nil
}

func bind(ctx context.Context, tx *sql.Tx, key []byte, request requestEnvelope) error {
	body, signature, err := signedRequest(ctx, tx, key, request)
	if err != nil {
		return err
	}
	q, args, err := goqu.Dialect("postgres").Select(
		goqu.Func("pg_catalog.set_config", "basyx_enforcement.body", body, true),
		goqu.Func("pg_catalog.set_config", "basyx_enforcement.mac", signature, true),
	).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("DBPOLICY-BIND-CONTEXT: %w", err)
	}
	return nil
}
