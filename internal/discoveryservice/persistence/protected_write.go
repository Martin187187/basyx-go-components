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

package persistencepostgresql

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

func (p *PostgreSQLDiscoveryDatabase) writeProtectedAssetLinks(ctx context.Context, id string, assets []types.ISpecificAssetID, appendLinks bool) error {
	documents := make([]map[string]any, 0, len(assets))
	for _, asset := range assets {
		value, err := jsonization.ToJsonable(asset)
		if err != nil {
			return common.NewErrBadRequest("DISC-WRITEASSET-CONVERT " + err.Error())
		}
		documents = append(documents, value)
	}
	raw, err := json.Marshal(documents)
	if err != nil {
		return fmt.Errorf("DISC-WRITEASSET-ENCODE: %w", err)
	}
	err = p.protectedWriter.WriteDiscoveryAssetLinks(ctx, id, string(raw), appendLinks)
	switch {
	case err == nil:
		return nil
	case common.IsErrNotFound(err):
		return common.NewErrNotFound(fmt.Sprintf("Shell for identifier %s not found", id))
	case common.IsErrDenied(err), common.IsErrServiceUnavailable(err), common.IsErrBadRequest(err):
		return err
	default:
		return discoveryWriteError(ctx, err, "DISC-WRITEASSET-PERSIST", "Failed to store specific asset IDs. See console for information.")
	}
}
