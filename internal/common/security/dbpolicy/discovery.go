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
	"fmt"
	"slices"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

// AssetLookupSelection carries the decoded public request and its service representation.
type AssetLookupSelection struct {
	Profile      string            `json:"profile"`
	EncodedIDs   []string          `json:"assetIds,omitempty"`
	Links        []model.AssetLink `json:"links"`
	CreatedAfter *time.Time        `json:"createdAfter,omitempty"`
}

type dtrDescriptorAssetLookupKey struct{}

// WithDTRDescriptorAssetLookup carries the public asset selector to the signed descriptor page.
func WithDTRDescriptorAssetLookup(ctx context.Context, encoded []string, links []model.AssetLink) context.Context {
	return context.WithValue(ctx, dtrDescriptorAssetLookupKey{}, &AssetLookupSelection{
		Profile: "dtr", EncodedIDs: slices.Clone(encoded), Links: slices.Clone(links),
	})
}

// ReadAssetLinkPage looks up identifiers with the exact body, route, cursor and limit in the signed request.
func (r *Reader) ReadAssetLinkPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, selection AssetLookupSelection) ([]string, string, error) {
	return r.readAssetLookup(ctx, primary, limit, cursor, selection, "POST", auth.AssetLinkLookupPattern, "basyx_enforcement.lookup_shells_by_asset_link")
}

// ReadEncodedAssetLinkPage binds all decoded name / value pairs and the submitted SpecificAssetID tokens to the signed GET.
func (r *Reader) ReadEncodedAssetLinkPage(ctx context.Context, primary *sql.DB, limit int32, cursor string, selection AssetLookupSelection) ([]string, string, error) {
	return r.readAssetLookup(ctx, primary, limit, cursor, selection, "GET", auth.AssetIDLookupPattern, "basyx_enforcement.lookup_shells_by_asset_ids")
}

func (r *Reader) readAssetLookup(ctx context.Context, primary *sql.DB, limit int32, cursor string, selection AssetLookupSelection, method, path, operation string) ([]string, string, error) {
	if selection.Links == nil {
		selection.Links = []model.AssetLink{}
	}
	req := requestEnvelope{Method: method, Path: path, Limit: limit, Cursor: cursor, AssetLookup: &selection}
	return r.readIdentifierPage(ctx, primary, req, operation, "DISC")
}

// ReadDiscoveryAssetLinks returns authorized SpecificAssetIDs and the revision in the same bound transaction.
func (r *Reader) ReadDiscoveryAssetLinks(ctx context.Context, primary *sql.DB, identifier string) ([]byte, int64, error) {
	var document []byte
	var revision int64
	err := r.readRoot(ctx, primary, identifier, "/lookup/shells/", "", func(tx *sql.Tx) error {
		query, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_discovery_asset_links")).Select("document", "resource_revision").ToSQL()
		if err != nil {
			return fmt.Errorf("DBPOLICY-ASSETLINKS-QUERY: %w", err)
		}
		return tx.QueryRowContext(ctx, query, args...).Scan(&document, &revision)
	})
	return document, revision, err
}
