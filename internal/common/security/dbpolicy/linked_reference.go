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
	"math"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

// LinkedDisposition identifies which step in the public Shell route completed.
type LinkedDisposition string

// Public Shell-linked outcomes retain the existing failure stage.
const (
	LinkedShellHidden      LinkedDisposition = "shell_hidden"
	LinkedReferenceAbsent  LinkedDisposition = "unlinked"
	LinkedTargetHidden     LinkedDisposition = "target_hidden"
	LinkedTargetVisible    LinkedDisposition = "visible"
	LinkedInvalidPathLevel LinkedDisposition = "invalid_level"
	LinkedInvalidExtent    LinkedDisposition = "invalid_extent"
)

// LinkedRepresentation selects the fixed projection expected by a Shell-linked handler.
type LinkedRepresentation string

// Each representation has a separate fixed database projection.
const (
	LinkedReference        LinkedRepresentation = "$reference"
	LinkedMetadata         LinkedRepresentation = "$metadata"
	LinkedPaths            LinkedRepresentation = "$path"
	LinkedValue            LinkedRepresentation = "$value"
	LinkedFull             LinkedRepresentation = ""
	LinkedElementMetadata  LinkedRepresentation = "submodel-elements/$metadata"
	LinkedElementReference LinkedRepresentation = "submodel-elements/$reference"
	LinkedElementPaths     LinkedRepresentation = "submodel-elements/$path"
	LinkedElementFull      LinkedRepresentation = "submodel-elements"
	LinkedElementValue     LinkedRepresentation = "submodel-elements/$value"
)

// LinkedSubmodel contains a protected disposition and the authorized metadata when requested.
type LinkedSubmodel struct {
	Disposition LinkedDisposition
	Metadata    []byte
}

func linkedSubmodelRequest(ctx context.Context) (requestEnvelope, LinkedRepresentation, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != http.MethodGet {
		return requestEnvelope{}, "", false
	}
	return linkedSubmodelPath(op.Method, op.Path)
}

func linkedSubmodelPath(method, path string) (requestEnvelope, LinkedRepresentation, bool) {
	shell, submodel, ok := strings.Cut(path, "/submodels/")
	if !ok {
		return requestEnvelope{}, "", false
	}
	rawShell, shellOK := strings.CutPrefix(shell, "/shells/")
	rawTarget, suffix, hasSuffix := strings.Cut(submodel, "/")
	representation := LinkedRepresentation(suffix)
	elementPath := linkedElementPath(suffix)
	if !shellOK || (hasSuffix && !isQualifiedLinkedRepresentation(representation) && elementPath == "") {
		return requestEnvelope{}, "", false
	}
	shellID, err := common.DecodeAPIIdentifier(rawShell)
	if err != nil || !common.MatchesResourcePath(shell, "/shells/", shellID, "") {
		return requestEnvelope{}, "", false
	}
	targetID, err := common.DecodeAPIIdentifier(rawTarget)
	if hasSuffix {
		suffix = "/" + suffix
	}
	if err != nil || !common.MatchesResourcePath(submodel, "", targetID, suffix) {
		return requestEnvelope{}, "", false
	}
	return requestEnvelope{Method: method, Path: path, ShellIdentifier: shellID, Identifier: targetID, ElementPath: elementPath}, representation, true
}

func linkedElementPath(suffix string) string {
	if isQualifiedLinkedRepresentation(LinkedRepresentation(suffix)) {
		return ""
	}
	const base = "submodel-elements/"
	path, ok := strings.CutPrefix(suffix, base)
	element, _, _ := strings.Cut(path, "/")
	if !ok || element == "" || !auth.IsProtectedElementRead(base+element, suffix) {
		return ""
	}
	return element
}

type linkedElementTransactionKey struct{}

type linkedElementTransaction struct {
	reader           *Reader
	request          requestEnvelope
	tx               *sql.Tx
	projectionFailed bool
}

var errLinkedElementResponse = errors.New("DBPOLICY-LINKEDELEMENT-RESPONSE projection already mapped the read error")

// WithLinkedElement authorizes the enclosing Shell and reuses the same signed snapshot for the direct element projection.
func (r *Reader) WithLinkedElement(ctx context.Context, primary *sql.DB, shell, target, element, level string, read func(context.Context)) (LinkedDisposition, error) {
	req, _, ok := linkedSubmodelRequest(ctx)
	if !ok || req.ShellIdentifier != shell || req.Identifier != target || req.ElementPath == "" || req.ElementPath != element {
		return "", fmt.Errorf("DBPOLICY-LINKEDELEMENT-TARGET verified Shell, Submodel and element route required")
	}
	req.CoreOnly = level == "core"
	op, _ := auth.OperationFromContext(ctx)
	req.RequireRelationship, _ = op.RelationshipRequirement()
	var disposition LinkedDisposition
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.read_linked_element_membership")).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-LINKEDELEMENT-QUERY: %w", err)
		}
		if err = tx.QueryRowContext(ctx, q, args...).Scan(&disposition); err != nil {
			return fmt.Errorf("DBPOLICY-LINKEDELEMENT-MEMBERSHIP: %w", err)
		}
		if disposition == "linked" {
			disposition = LinkedTargetVisible
			bound := &linkedElementTransaction{reader: r, request: req, tx: tx}
			read(context.WithValue(ctx, linkedElementTransactionKey{}, bound))
			if bound.projectionFailed {
				return errLinkedElementResponse
			}
		}
		return nil
	})
	if errors.Is(err, errLinkedElementResponse) {
		err = nil
	}
	return disposition, err
}

func isQualifiedLinkedRepresentation(representation LinkedRepresentation) bool {
	switch representation {
	case LinkedReference, LinkedMetadata, LinkedPaths, LinkedValue, LinkedElementMetadata, LinkedElementReference, LinkedElementPaths, LinkedElementFull, LinkedElementValue:
		return true
	default:
		return false
	}
}

// LinkedSubmodelAdmission checks the scoped relationships used by middleware before decoding the public request.
func (r *Reader) LinkedSubmodelAdmission(primary *sql.DB) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		req, _, ok := linkedSubmodelRequest(ctx)
		if !ok {
			return false, nil
		}
		var allowed bool
		err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
			q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.linked_reference_admission")).ToSQL()
			if err != nil {
				return fmt.Errorf("DBPOLICY-LINKEDREFERENCE-ADMISSIONQUERY: %w", err)
			}
			return tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
		})
		return allowed, err
	}
}

// ReadLinkedSubmodel binds both identifiers and the representation to a single authorized snapshot.
func (r *Reader) ReadLinkedSubmodel(ctx context.Context, primary *sql.DB, shell, target string, expected LinkedRepresentation) (LinkedSubmodel, error) {
	req, representation, ok := linkedSubmodelRequest(ctx)
	if !ok || representation != expected || (expected != LinkedMetadata && expected != LinkedReference) || req.ShellIdentifier != shell || req.Identifier != target {
		return LinkedSubmodel{}, fmt.Errorf("DBPOLICY-LINKEDREFERENCE-TARGET verified Shell and Submodel route required")
	}
	var result LinkedSubmodel
	var revision sql.NullInt64
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		query := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_linked_submodel_reference")).Select("disposition", "resource_revision")
		dest := []any{&result.Disposition, &revision}
		if expected == LinkedMetadata {
			query = goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_linked_submodel_metadata")).Select("disposition", "resource_revision", "metadata")
			dest = append(dest, &result.Metadata)
		}
		q, args, err := query.Prepared(true).ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-LINKEDREFERENCE-BUILD: %w", err)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(dest...)
	})
	if err != nil {
		return LinkedSubmodel{}, err
	}
	if result.Disposition == LinkedTargetVisible {
		if !revision.Valid {
			return LinkedSubmodel{}, fmt.Errorf("DBPOLICY-LINKEDREFERENCE-REVISION missing visible Submodel revision")
		}
		conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, target), revision.Int64)
	}
	return result, nil
}

// ReadLinkedProjection binds the Shell, target and public representation modifiers to one snapshot.
func (r *Reader) ReadLinkedProjection(ctx context.Context, primary *sql.DB, shell, target string, expected LinkedRepresentation, level, extent string, read func(*sql.Tx) error) error {
	req, representation, ok := linkedSubmodelRequest(ctx)
	if !ok || representation != expected || (expected != LinkedPaths && expected != LinkedValue && expected != LinkedFull) || req.ShellIdentifier != shell || req.Identifier != target {
		return fmt.Errorf("DBPOLICY-LINKEDPROJECTION-TARGET verified Shell-linked projection required")
	}
	req.LinkedPathLevel = linkedProjectionLevel(level)
	if expected == LinkedValue || expected == LinkedFull {
		req.LinkedExtent = linkedProjectionExtent(extent)
	}
	return r.read(ctx, primary, req, read)
}

func linkedProjectionLevel(level string) string {
	switch level {
	case "", "deep":
		return "deep"
	case "core":
		return "core"
	default:
		return "invalid"
	}
}

func linkedProjectionExtent(extent string) string {
	switch extent {
	case "", "withoutBlobValue":
		return "withoutBlobValue"
	case "withBlobValue":
		return extent
	default:
		return "invalid"
	}
}

// LinkedProjectionDisposition translates scoped projection errors into the public admission stage.
func LinkedProjectionDisposition(err error) LinkedDisposition {
	if errors.Is(err, sql.ErrNoRows) {
		return LinkedTargetHidden
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-LINKEDPROJECTION-SHELL":
			return LinkedShellHidden
		case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-LINKEDPROJECTION-LINK":
			return LinkedReferenceAbsent
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-LINKEDPROJECTION-LEVEL":
			return LinkedInvalidPathLevel
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-LINKEDPROJECTION-EXTENT":
			return LinkedInvalidExtent
		}
	}
	return ""
}

func linkedElementPageRepresentation(representation LinkedRepresentation) bool {
	switch representation {
	case LinkedElementMetadata, LinkedElementReference, LinkedElementPaths, LinkedElementFull, LinkedElementValue:
		return true
	default:
		return false
	}
}

// ReadLinkedElementPage binds a decoded continuation to the same authorized Shell and target snapshot.
func (r *Reader) ReadLinkedElementPage(ctx context.Context, primary *sql.DB, shell, target string, expected LinkedRepresentation, level, extent, cursor string, pageLimit int, read func(*sql.Tx) error) error {
	req, rep, ok := linkedSubmodelRequest(ctx)
	if !ok || rep != expected || !linkedElementPageRepresentation(expected) ||
		req.ShellIdentifier != shell || req.Identifier != target {
		return fmt.Errorf("DBPOLICY-LINKEDTOPPAGE-TARGET verified Shell-linked element page required")
	}
	if pageLimit < 1 || pageLimit > math.MaxInt32 {
		return common.NewErrBadRequest("DBPOLICY-LINKEDTOPPAGE-LIMIT invalid page limit")
	}
	if expected == LinkedElementPaths || expected == LinkedElementFull || expected == LinkedElementValue {
		req.LinkedPathLevel = linkedProjectionLevel(level)
	}
	if expected == LinkedElementFull {
		req.LinkedExtent = linkedProjectionExtent(extent)
	}
	req.Cursor, req.Limit = cursor, int32(pageLimit)
	return r.read(ctx, primary, req, read)
}
