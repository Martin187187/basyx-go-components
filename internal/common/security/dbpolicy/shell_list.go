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
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

type shellListSelection struct {
	ShortName string           `json:"idShort,omitempty"`
	AssetIDs  []shellListAsset `json:"assets,omitempty"`
	Created   *shellListTime   `json:"created,omitempty"`
	Updated   *shellListTime   `json:"updated,omitempty"`
}
type shellListAsset struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type shellListTime struct {
	Second   string `json:"second"`
	Fraction string `json:"fraction"`
}

func shellListCutoff(t *common.PreciseDateTime) *shellListTime {
	if t == nil {
		return nil
	}
	return &shellListTime{Second: t.Time().UTC().Truncate(time.Second).Format(time.RFC3339), Fraction: t.FractionalSecondDigits()}
}

// ReadShellList applies the public reference-list selectors in the same signed snapshot as the scoped policy and grants.
func (r *Reader) ReadShellList(ctx context.Context, primary *sql.DB, limit int32, cursor, name string, assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime) ([]string, string, error) {
	request := shellListRequest("/shells/$reference", limit, cursor, name, assets, created, updated)
	return r.readIdentifierPage(ctx, primary, request, "basyx_enforcement.list_shell_references", "AASREPO")
}

func shellListRequest(path string, limit int32, cursor, name string, assets []types.ISpecificAssetID, created, updated *common.PreciseDateTime) requestEnvelope {
	selection := shellListSelection{ShortName: name, Created: shellListCutoff(created), Updated: shellListCutoff(updated)}
	for _, asset := range assets {
		if asset != nil {
			selection.AssetIDs = append(selection.AssetIDs, shellListAsset{Name: asset.Name(), Value: asset.Value()})
		}
	}
	return requestEnvelope{Method: "GET", Path: path, Limit: limit, Cursor: cursor, ShellList: &selection}
}
