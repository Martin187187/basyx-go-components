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

package dppapiservice

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	submodelelements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	dppapi "github.com/eclipse-basyx/basyx-go-components/pkg/dppapiservice/go"
)

func formatCurrentPassportSections(rows *sql.Rows, statusColumns int, metadata json.RawMessage, representation string) (json.RawMessage, error) {
	sections, err := submodelelements.ReadProjectedDPPSections(rows, statusColumns, decodeCurrentPassportSection)
	if err != nil {
		return nil, err
	}
	return dppapi.EncodeCurrentPassportSections(metadata, sections, representation)
}

func decodeCurrentPassportSection(document []byte) (types.ISubmodel, error) {
	var header map[string]any
	if err := common.DecodeJSONPreservingNumbers(document, &header); err != nil {
		return nil, fmt.Errorf("DPP-READCURRENT-SECTIONHEADER: %w", err)
	}
	model, err := jsonization.SubmodelFromJsonable(header)
	if err != nil {
		return nil, fmt.Errorf("DPP-READCURRENT-SECTION: %w", err)
	}
	return model, nil
}
