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
	"fmt"
	"net/http"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

func embeddedDescriptorRequest(ctx context.Context, method string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || op.Method != method {
		return requestEnvelope{}, false
	}
	parent, child, valid := decodeEmbeddedDescriptorPath(op.Path)
	return requestEnvelope{Method: op.Method, Path: op.Path, ShellIdentifier: parent, Identifier: child}, valid
}

func decodeEmbeddedDescriptorPath(path string) (parent, child string, valid bool) {
	segments := strings.Split(path, "/")
	if len(segments) != 5 || segments[0] != "" || segments[1] != "shell-descriptors" || segments[3] != "submodel-descriptors" {
		return "", "", false
	}
	parent, parentErr := common.DecodeAPIIdentifier(segments[2])
	child, childErr := common.DecodeAPIIdentifier(segments[4])
	return parent, child, parentErr == nil && childErr == nil
}

const embeddedDescriptorParentPrefix = "/shell-descriptors/"
const embeddedDescriptorPageSuffix = "/submodel-descriptors"

func embeddedDescriptorCollectionRequest(ctx context.Context, method string) (requestEnvelope, bool) {
	op, ok := auth.OperationFromContext(ctx)
	between, found := strings.CutPrefix(op.Path, embeddedDescriptorParentPrefix)
	encoded, page := strings.CutSuffix(between, embeddedDescriptorPageSuffix)
	if !ok || !found || !page || op.Method != method {
		return requestEnvelope{}, false
	}
	parent, err := common.DecodeAPIIdentifier(encoded)
	if err != nil {
		return requestEnvelope{}, false
	}
	return requestEnvelope{Method: op.Method, Path: op.Path, Identifier: parent}, true
}

// EmbeddedDescriptorAdmission checks scoped parent grants for the addressed read.
func (r *Reader) EmbeddedDescriptorAdmission(primary *sql.DB) func(context.Context) (bool, error) {
	return r.embeddedDescriptorAdmission(primary, func(ctx context.Context) (requestEnvelope, bool) {
		return embeddedDescriptorRequest(ctx, http.MethodGet)
	})
}

// EmbeddedDescriptorPageAdmission checks the scoped grant for an addressed child list.
func (r *Reader) EmbeddedDescriptorPageAdmission(primary *sql.DB) func(context.Context) (bool, error) {
	return r.embeddedDescriptorAdmission(primary, func(ctx context.Context) (requestEnvelope, bool) {
		return embeddedDescriptorCollectionRequest(ctx, http.MethodGet)
	})
}

func (r *Reader) embeddedDescriptorAdmission(primary *sql.DB, request func(context.Context) (requestEnvelope, bool)) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		req, ok := request(ctx)
		if !ok {
			return false, nil
		}
		var allowed bool
		err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
			q, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func("basyx_enforcement.embedded_descriptor_admission")).ToSQL()
			if err != nil {
				return fmt.Errorf("DBPOLICY-EMBEDDEDESC-ADMISSIONQUERY: %w", err)
			}
			return tx.QueryRowContext(ctx, q, args...).Scan(&allowed)
		})
		return allowed, err
	}
}

// ReadEmbeddedDescriptor returns the selected document and its parent revision from one scoped snapshot.
func (r *Reader) ReadEmbeddedDescriptor(ctx context.Context, primary *sql.DB, parentID, childID string) ([]byte, int64, error) {
	req, ok := embeddedDescriptorRequest(ctx, http.MethodGet)
	if !ok || req.ShellIdentifier != parentID || req.Identifier != childID {
		return nil, 0, fmt.Errorf("DBPOLICY-EMBEDDEDESC-ROUTE verified embedded Submodel Descriptor required")
	}
	var document []byte
	var revision int64
	err := r.read(ctx, primary, req, func(tx *sql.Tx) error {
		q, args, e := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_embedded_descriptor")).
			Select("document", "resource_revision").ToSQL()
		if e != nil {
			return fmt.Errorf("DBPOLICY-EMBEDDEDESC-QUERY: %w", e)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&document, &revision)
	})
	return document, revision, err
}

// ReadEmbeddedDescriptorPage binds the parent, cursor and limit to the authorized child page.
func (r *Reader) ReadEmbeddedDescriptorPage(ctx context.Context, primary *sql.DB, parentID string, limit int32, cursor string) ([]byte, string, int64, error) {
	req := requestEnvelope{Identifier: parentID, Limit: limit, Cursor: cursor}
	var documents []byte
	var next sql.NullString
	var revision int64
	err := r.readRootRequest(ctx, primary, req, embeddedDescriptorParentPrefix, embeddedDescriptorPageSuffix, func(tx *sql.Tx) error {
		q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_embedded_descriptor_page")).
			Select("documents", "next_cursor", "resource_revision").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-EMBEDDEDESCPAGE-QUERY: %w", err)
		}
		return tx.QueryRowContext(ctx, q, args...).Scan(&documents, &next, &revision)
	})
	return documents, next.String, revision, err
}
