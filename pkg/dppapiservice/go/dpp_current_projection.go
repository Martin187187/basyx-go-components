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

package dppapi

import (
	"encoding/json"
	"fmt"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// EncodeCurrentPassportSections formats the content trees already authorized in PostgreSQL.
func EncodeCurrentPassportSections(metadata json.RawMessage, content []types.ISubmodel, representation string) (json.RawMessage, error) {
	var header dppDocument
	if err := common.DecodeJSONPreservingNumbers(metadata, &header); err != nil {
		return nil, fmt.Errorf("DPP-READCURRENT-HEADER: %w", err)
	}
	sections, err := selectedContentSubmodelsForHeader(header, "", content)
	if err != nil {
		return nil, fmt.Errorf("DPP-READCURRENT-SELECT: %w", err)
	}
	if len(sections) != len(content) || len(sections) < 1 || len(sections) > 2 {
		return nil, fmt.Errorf("DPP-READCURRENT-SECTIONS invalid authorized content selection")
	}
	var document dppDocument
	switch Representation(representation) {
	case REPRESENTATION_FULL:
		document, err = composeFullResolvedDPP(header, sections, nil)
	case REPRESENTATION_COMPRESSED:
		var specifications map[string]struct{}
		specifications, err = contentSpecificationSetFromHeader(header)
		if err == nil {
			document, err = composeCompressedResolvedDPP(header, specifications, sections, nil)
		}
	default:
		return nil, fmt.Errorf("DPP-READCURRENT-REPRESENTATION unknown signed representation")
	}
	if err != nil {
		return nil, fmt.Errorf("DPP-READCURRENT-DOCUMENT: %w", err)
	}
	return json.Marshal(document)
}
