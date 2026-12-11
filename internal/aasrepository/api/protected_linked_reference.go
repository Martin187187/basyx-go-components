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

package api

import (
	"context"
	"fmt"
	"net/http"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	gen "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model/grammar"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	submodelapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	smdb "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
)

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedSubmodel(ctx context.Context, operation, shellToken, submodelToken string, representation dbpolicy.LinkedRepresentation) gen.ImplResponse {
	shell, submodel, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, submodelToken, operation)
	if !ok {
		return response
	}
	outcome, err := s.assetAdministrationShellBackend.ReadLinkedSubmodel(ctx, shell, submodel, representation)
	if err != nil {
		return linkedSubmodelReadError(err, operation, representation)
	}
	switch outcome.Disposition {
	case dbpolicy.LinkedShellHidden:
		if _, denied, authorized := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !authorized {
			return denied
		}
		return linkedShellNotFound(shell, operation)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, submodel, operation)
	case dbpolicy.LinkedTargetHidden:
		if representation == dbpolicy.LinkedMetadata {
			return submodelapi.SubmodelMetadataResponse(nil, common.NewErrNotFound(submodel))
		}
		return submodelapi.SubmodelReferenceResponse(nil, common.NewErrNotFound(submodel))
	case dbpolicy.LinkedTargetVisible:
		if representation == dbpolicy.LinkedMetadata {
			return submodelapi.SubmodelMetadataResponse(smdb.DecodeLinkedMetadata(outcome.Metadata, submodel))
		}
		key := types.NewKey(types.KeyTypesSubmodel, submodel)
		return submodelapi.SubmodelReferenceResponse(types.NewReference(types.ReferenceTypesModelReference, []types.IKey{key}), nil)
	default:
		return newAPIErrorResponse(common.NewInternalServerError("AASREPO-LINKEDREFERENCE-RESULT unexpected database disposition"), http.StatusInternalServerError, operation, "GetSubmodelReference")
	}
}

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedElement(ctx context.Context, operation, shellToken, submodelToken, element, level string, project func(context.Context) (gen.ImplResponse, error)) (gen.ImplResponse, error) {
	shell, target, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, submodelToken, operation)
	if !ok {
		return response, nil
	}
	var projectionErr error
	disposition, err := s.assetAdministrationShellBackend.WithLinkedElement(ctx, shell, target, element, level, func(bound context.Context) {
		response, projectionErr = project(bound)
	})
	if err != nil {
		return linkedSubmodelReadError(err, operation, dbpolicy.LinkedFull), nil
	}
	switch disposition {
	case dbpolicy.LinkedShellHidden:
		if _, denied, authorized := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !authorized {
			return denied, nil
		}
		return linkedShellNotFound(shell, operation), nil
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation), nil
	case dbpolicy.LinkedTargetVisible:
		return response, projectionErr
	default:
		return linkedSubmodelReadError(fmt.Errorf("AASREPO-LINKEDELEMENT-DISPOSITION unexpected database disposition"), operation, dbpolicy.LinkedFull), nil
	}
}

func linkedSubmodelReadError(err error, operation string, representation dbpolicy.LinkedRepresentation) gen.ImplResponse {
	detail := "GetSubmodelReference"
	if representation == dbpolicy.LinkedMetadata {
		detail = "GetSubmodelByIDMetadata"
	}
	if common.IsErrServiceUnavailable(err) || common.IsPostgresErrorCode(err, "0A000") {
		return newAPIErrorResponse(common.NewErrServiceUnavailable("AASREPO-LINKEDREFERENCE-POLICY protected Shell-linked read unavailable"), http.StatusServiceUnavailable, operation, detail)
	}
	return newAPIErrorResponse(fmt.Errorf("AASREPO-LINKEDREFERENCE-READ: %w", err), http.StatusInternalServerError, operation, detail)
}

func linkedShellNotFound(shell, operation string) gen.ImplResponse {
	err := common.NewErrNotFound("AASREPO-GETAASBYID-AASNOTFOUND Asset Administration Shell with ID '" + shell + "' not found")
	return superpathShellErrorResponse(err, operation, "GetAssetAdministrationShellByID")
}

func linkedMemberNotFound(shell, submodel, operation string) gen.ImplResponse {
	err := common.NewErrNotFound("AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND Submodel reference to Submodel with ID '" + submodel + "' not found in Asset Administration Shell with ID '" + shell + "'")
	return newAPIErrorResponse(err, http.StatusNotFound, operation, "SubmodelNotFound")
}

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedPaths(ctx context.Context, operation, shellToken, targetToken, level string) gen.ImplResponse {
	shell, target, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, targetToken, operation)
	if !ok {
		return response
	}
	paths, disposition, err := s.assetAdministrationShellBackend.ReadLinkedPaths(ctx, shell, target, level)
	switch disposition {
	case dbpolicy.LinkedShellHidden:
		return linkedShellNotFound(shell, operation)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation)
	case dbpolicy.LinkedTargetHidden:
		return submodelapi.SubmodelPathResponse(nil, common.NewErrNotFound(target))
	case dbpolicy.LinkedInvalidPathLevel:
		return submodelapi.InvalidSubmodelPathLevel()
	}
	if common.IsPostgresErrorCode(err, "0A000") {
		err = common.NewErrServiceUnavailable("SMREPO-ADDRESSEDPATHS-UNQUALIFIED unsupported path policy or structure")
	}
	return submodelapi.SubmodelPathResponse(paths, err)
}

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedValue(ctx context.Context, operation, shellToken, targetToken, level, extent string) gen.ImplResponse {
	shell, target, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, targetToken, operation)
	if !ok {
		return response
	}
	value, disposition, err := s.assetAdministrationShellBackend.ReadLinkedValue(ctx, shell, target, level, extent)
	switch disposition {
	case dbpolicy.LinkedShellHidden:
		if _, denied, ok := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !ok {
			return denied
		}
		return linkedShellNotFound(shell, operation)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation)
	case dbpolicy.LinkedTargetHidden:
		return submodelapi.SubmodelValueResponse(nil, common.NewErrNotFound(target))
	case dbpolicy.LinkedInvalidPathLevel, dbpolicy.LinkedInvalidExtent:
		if _, invalid, ok := submodelapi.SubmodelValueModifiers(level, extent); !ok {
			return invalid
		}
		return submodelapi.SubmodelValueResponse(nil, common.NewInternalServerError("AASREPO-LINKEDVALUE-MODIFIERS unexpected modifier disposition"))
	}
	if common.IsPostgresErrorCode(err, "0A000") {
		err = common.NewErrServiceUnavailable("SMREPO-ROOTVALUE-UNQUALIFIED unsupported value policy or representation")
	}
	return submodelapi.SubmodelValueResponse(value, err)
}

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedFull(ctx context.Context, operation, shellToken, targetToken, level, extent string) gen.ImplResponse {
	shell, target, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, targetToken, operation)
	if !ok {
		return response
	}
	model, disposition, err := s.assetAdministrationShellBackend.ReadLinkedFull(ctx, shell, target, level, extent)
	switch disposition {
	case dbpolicy.LinkedShellHidden:
		if _, denied, ok := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !ok {
			return denied
		}
		return linkedShellNotFound(shell, operation)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation)
	case dbpolicy.LinkedTargetHidden:
		return submodelapi.SubmodelReadResponse(ctx, nil, common.NewErrNotFound(target))
	case dbpolicy.LinkedInvalidPathLevel, dbpolicy.LinkedInvalidExtent:
		if _, invalid, ok := submodelapi.SubmodelReadModifiers(level, extent); !ok {
			return invalid
		}
		return submodelapi.SubmodelReadResponse(ctx, nil, common.NewInternalServerError("AASREPO-LINKEDSUBMODEL-MODIFIERS unexpected modifier disposition"))
	}
	if common.IsPostgresErrorCode(err, "0A000") {
		err = common.NewErrServiceUnavailable("SMREPO-ROOTPROJECTION-UNQUALIFIED unsupported Submodel policy or representation")
	}
	return submodelapi.SubmodelReadResponse(ctx, model, err)
}

func (s *AssetAdministrationShellRepositoryAPIAPIService) protectedLinkedElementPage(ctx context.Context, operation, shellToken, targetToken string, limit int32, level, extent, cursor string, representation dbpolicy.LinkedRepresentation) gen.ImplResponse {
	decoded, detail, err := common.DecodeAPIPagination(limit, cursor)
	if err != nil {
		return common.NewErrorResponse(err, http.StatusBadRequest, componentName, operation, detail)
	}
	shell, target, response, ok := decodeAASAndSubmodelIdentifiers(shellToken, targetToken, operation)
	if !ok {
		return response
	}
	page, err := s.assetAdministrationShellBackend.ReadLinkedElementPage(ctx, shell, target, representation, level, extent, decoded, limit)
	switch dbpolicy.LinkedProjectionDisposition(err) {
	case dbpolicy.LinkedShellHidden:
		if _, denied, ok := SuperpathShellContext(ctx, operation, shell, grammar.RightsEnumREAD); !ok {
			return denied
		}
		return linkedShellNotFound(shell, operation)
	case dbpolicy.LinkedReferenceAbsent:
		return linkedMemberNotFound(shell, target, operation)
	case dbpolicy.LinkedInvalidPathLevel, dbpolicy.LinkedInvalidExtent:
		if representation == dbpolicy.LinkedElementPaths {
			return submodelapi.InvalidElementPathPageLevel()
		}
		if _, invalid, ok := submodelapi.ElementTreePageModifiers(representation == dbpolicy.LinkedElementValue, level, extent); !ok {
			return invalid
		}
	}
	switch representation {
	case dbpolicy.LinkedElementFull:
		return submodelapi.ElementFullPageResponse(page.Elements, page.Next, err)
	case dbpolicy.LinkedElementValue:
		return submodelapi.ElementValuePageResponse(page.Values, page.Next, err)
	case dbpolicy.LinkedElementMetadata:
		return submodelapi.ElementMetadataPageResponse(page.Metadata, page.Next, err)
	case dbpolicy.LinkedElementPaths:
		return submodelapi.ElementPathPageResponse(page.Paths, page.Next, err)
	default:
		return submodelapi.ElementReferencePageResponse(page.References, page.Next, err)
	}
}
