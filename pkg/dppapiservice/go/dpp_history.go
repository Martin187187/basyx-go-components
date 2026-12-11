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
	"net/http"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

// ComposeDatedPassport formats the typed historical members authorized by the database.
func ComposeDatedPassport(metadata, content, compound json.RawMessage, section string, representation Representation, readErr error) (ImplResponse, error) {
	if common.IsErrDenied(readErr) {
		return ImplResponse{}, readErr
	}
	if readErr != nil {
		return mapPersistenceError(readErr, http.StatusInternalServerError), nil
	}
	if len(compound) != 0 {
		return composeDatedSections(metadata, compound, representation), nil
	}
	if section != "" {
		return composeDatedSection(metadata, content, section, representation), nil
	}
	resolved, err := datedPassportMembers(metadata, content)
	if err != nil {
		return mapPersistenceError(err, http.StatusInternalServerError), nil
	}
	document, err := composeResolvedDPP(resolved, normalizeRepresentation(representation))
	if err != nil {
		return mapPersistenceError(err, http.StatusInternalServerError), nil
	}
	return Response(http.StatusOK, document), nil
}

func composeDatedSection(metadata, content json.RawMessage, section string, representation Representation) ImplResponse {
	header, err := datedPassportHeader(metadata)
	if err != nil {
		return mapPersistenceError(err, http.StatusInternalServerError)
	}
	if representation == REPRESENTATION_FULL {
		header["elements"] = content
	} else {
		header[section] = content
	}
	return Response(http.StatusOK, header)
}

type datedSection struct {
	Name    string
	Wire    bool
	Content json.RawMessage
}

func composeDatedSections(metadata, compound json.RawMessage, representation Representation) ImplResponse {
	header, err := datedPassportHeader(metadata)
	if err != nil {
		return mapPersistenceError(err, http.StatusInternalServerError)
	}
	var sections []datedSection
	if err := json.Unmarshal(compound, &sections); err != nil {
		return mapPersistenceError(fmt.Errorf("DPP-READDATE-SECTIONS: %w", err), http.StatusInternalServerError)
	}
	full := representation == REPRESENTATION_FULL
	elements := make([]any, 0, len(sections))
	for _, section := range sections {
		value, err := datedSectionContent(section, full)
		if err != nil {
			return mapPersistenceError(err, http.StatusInternalServerError)
		}
		if full {
			elements = append(elements, value)
		} else {
			header[section.Name] = value
		}
	}
	if full {
		header["elements"] = elements
	}
	return Response(http.StatusOK, header)
}

func datedSectionContent(section datedSection, full bool) (any, error) {
	if section.Wire {
		return section.Content, nil
	}
	member, err := decodeDatedSubmodel(section.Content)
	if err != nil {
		return nil, err
	}
	if full {
		return fullContentWithContext(member, dppSerializationContext{})
	}
	return compressedContentWithContext(member, dppSerializationContext{})
}

func datedPassportHeader(metadata json.RawMessage) (dppDocument, error) {
	member, err := decodeDatedSubmodel(metadata)
	if err != nil {
		return nil, err
	}
	return composeHeader(member)
}

func datedPassportMembers(metadata, content json.RawMessage) (resolvedDPP, error) {
	decoded, err := decodeDatedSubmodel(metadata)
	if err != nil {
		return resolvedDPP{}, err
	}
	resolved := resolvedDPP{metadata: decoded}
	if len(content) > 0 {
		selected, err := decodeDatedSubmodel(content)
		if err != nil {
			return resolvedDPP{}, err
		}
		resolved.submodels = []types.ISubmodel{selected}
	}
	return resolved, nil
}

func decodeDatedSubmodel(input json.RawMessage) (types.ISubmodel, error) {
	var value map[string]any
	if err := common.DecodeJSONPreservingNumbers(input, &value); err != nil {
		return nil, fmt.Errorf("DPP-READDATE-DECODE: %w", err)
	}
	submodel, err := jsonization.SubmodelFromJsonable(value)
	if err != nil {
		return nil, fmt.Errorf("DPP-READDATE-SUBMODEL: %w", err)
	}
	return submodel, nil
}
