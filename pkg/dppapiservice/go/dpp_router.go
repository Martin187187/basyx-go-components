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
// Author: Jannik Fried ( Fraunhofer IESE ), Aaron Zielstorff ( Fraunhofer IESE )

package dppapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	commonmodel "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
)

// DPPRepositoryRouter exposes DPP repository service operations as HTTP handlers.
//
// Fields:
//   - service: DPP repository service used by all HTTP route handlers
type DPPRepositoryRouter struct {
	service *DPPRepositoryService
}

// NewDPPRepositoryRouter creates an HTTP router adapter for the DPP repository service.
//
// Parameters:
//   - service: DPP repository service that executes domain operations
//
// Returns:
//   - *DPPRepositoryRouter: Router adapter exposing the service through HTTP handlers
func NewDPPRepositoryRouter(service *DPPRepositoryService) *DPPRepositoryRouter {
	return &DPPRepositoryRouter{service: service}
}

// OrderedRoutes returns DPP routes in registration order.
//
// Returns:
//   - []Route: DPP API routes ordered for deterministic registration
func (r *DPPRepositoryRouter) OrderedRoutes() []Route {
	return []Route{
		{"ReadDPPById", http.MethodGet, "/v1/dpps/{dppId}", r.ReadDPPById},
		{"DeleteDPPById", http.MethodDelete, "/v1/dpps/{dppId}", r.DeleteDPPById},
		{"UpdateDPPById", http.MethodPatch, "/v1/dpps/{dppId}", r.UpdateDPPById},
		{"CreateDPP", http.MethodPost, "/v1/dpps", r.CreateDPP},
		{"ReadDPPByProductId", http.MethodGet, "/v1/dppsByProductId/{productId}", r.ReadDPPByProductId},
		{"ReadDPPVersionByIdAndDate", http.MethodGet, "/v1/dppsByIdAndDate/{dppId}", r.ReadDPPVersionByIdAndDate},
		{"ReadDPPIdsByProductIds", http.MethodPost, "/v1/dppsByProductIds", r.ReadDPPIdsByProductIds},
		{"ReadDataElement", http.MethodGet, "/v1/dpps/{dppId}/elements/*", r.ReadDataElement},
		{"UpdateDataElement", http.MethodPatch, "/v1/dpps/{dppId}/elements/*", r.UpdateDataElement},
	}
}

// Routes returns DPP routes keyed by operation name.
//
// Returns:
//   - Routes: DPP API routes keyed by operation name
func (r *DPPRepositoryRouter) Routes() Routes {
	routes := make(Routes)
	for _, route := range r.OrderedRoutes() {
		routes[route.Name] = route
	}
	return routes
}

// ReadDPPById handles GET /v1/dpps/{dppId}.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing dppId path and representation query values
func (r *DPPRepositoryRouter) ReadDPPById(w http.ResponseWriter, req *http.Request) {
	representation, invalid := queryRepresentation(req)
	if invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	response, err := r.service.ReadDPPById(req.Context(), pathParam(req, "dppId"), representation)
	writeDPPResponse(w, response, err)
}

// DeleteDPPById handles DELETE /v1/dpps/{dppId}.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing the dppId path value
func (r *DPPRepositoryRouter) DeleteDPPById(w http.ResponseWriter, req *http.Request) {
	response, err := r.service.DeleteDPPById(req.Context(), pathParam(req, "dppId"))
	writeDPPResponse(w, response, err)
}

// PassportDeleteHandler removes the addressed passport through a scoped writer.
func PassportDeleteHandler(remove func(context.Context, string) (int, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		status, err := remove(req.Context(), pathParam(req, "dppId"))
		writeProtectedDPPMutation(w, status, nil, err)
	}
}

// UpdateDPPById handles PATCH /v1/dpps/{dppId}.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing the dppId path value and patch body
func (r *DPPRepositoryRouter) UpdateDPPById(w http.ResponseWriter, req *http.Request) {
	if invalid := queryCompressedWriteRepresentation(req, "UPDDPP"); invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	body, err := readRequestBody(w, req)
	if err != nil {
		writeDPPResponse(w, requestBodyErrorResponse("UPDDPP", err), nil)
		return
	}
	response, err := r.service.UpdateDPPFromJSON(req.Context(), pathParam(req, "dppId"), body)
	writeDPPResponse(w, response, err)
}

// CreateDPP handles POST /v1/dpps.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing the DPP creation body
func (r *DPPRepositoryRouter) CreateDPP(w http.ResponseWriter, req *http.Request) {
	serveDPPCreate(w, req, r.service.CreateDPPFromJSON)
}

// PassportCreateHandler uses the ordinary collection route decoder and success representation.
func PassportCreateHandler(mode commonmodel.VerificationMode, create func(context.Context, string, []byte, string, error) (int, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		serveDPPCreate(w, req, func(ctx context.Context, body []byte) (ImplResponse, error) {
			header, aas, submodels, err := prepareDPPCreate(body)
			if err != nil {
				return errorResponse(http.StatusBadRequest, err), nil
			}
			step, problem := verifyDPPCreate(mode, aas, submodels)
			if problem == nil {
				body, err = dppCreateCommand(body, header, submodels)
				if err != nil {
					return errorResponse(http.StatusServiceUnavailable, err), nil
				}
			}
			status, err := create(ctx, header.DigitalProductPassportID, body, step, problem)
			if err != nil {
				return errorResponse(status, err), nil
			}
			return Response(http.StatusCreated, CreateDppResponse{DigitalProductPassportId: header.DigitalProductPassportID}), nil
		})
	}
}

func dppCreateCommand(body []byte, header dppHeader, submodels []types.ISubmodel) ([]byte, error) {
	if len(submodels) == 1 || len(submodels) == 2 && len(header.ContentSpecificationIDs) == 1 &&
		!dppTypedCreateRequired(header, submodels[1]) {
		return body, nil
	}
	content := make([]map[string]any, 0, len(submodels)-1)
	for _, member := range submodels[1:] {
		document, err := jsonization.ToJsonable(member)
		if err != nil {
			return nil, fmt.Errorf("DPP-CREATE-CONTENT: %w", err)
		}
		content = append(content, document)
	}
	command, err := json.Marshal(struct {
		Passport json.RawMessage  `json:"passport"`
		Content  []map[string]any `json:"content"`
	}{Passport: body, Content: content})
	if err != nil {
		return nil, fmt.Errorf("DPP-CREATE-COMMAND: %w", err)
	}
	return command, nil
}

func dppTypedCreateRequired(header dppHeader, member types.ISubmodel) bool {
	if member.ID() != contentSubmodelID(header.DigitalProductPassportID, header.ContentSpecificationIDs[0]) {
		return true
	}
	for _, element := range member.SubmodelElements() {
		property, ok := element.(*types.Property)
		if !ok || property.ValueType() != types.DataTypeDefXSDString {
			return true
		}
	}
	return false
}

func serveDPPCreate(w http.ResponseWriter, req *http.Request, create func(context.Context, []byte) (ImplResponse, error)) {
	if invalid := queryCompressedWriteRepresentation(req, "CREATEDPP"); invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	body, err := readRequestBody(w, req)
	if err != nil {
		writeDPPResponse(w, requestBodyErrorResponse("CREATEDPP", err), nil)
		return
	}
	response, err := create(req.Context(), body)
	writeDPPResponse(w, response, err)
}

// ReadDPPByProductId handles GET /v1/dppsByProductId/{productId}.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing productId path and representation query values
func (r *DPPRepositoryRouter) ReadDPPByProductId(w http.ResponseWriter, req *http.Request) {
	representation, invalid := queryRepresentation(req)
	if invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	response, err := r.service.ReadDPPByProductId(req.Context(), pathParam(req, "productId"), representation)
	writeDPPResponse(w, response, err)
}

// ProductLookupHandler serves a scoped single-product read with the ordinary representation and error contract.
func ProductLookupHandler(lookup func(context.Context, string, string) (int, json.RawMessage, error)) http.HandlerFunc {
	return passportLookupHandler("productId", lookup)
}

// PassportByIDHandler serves the scoped single-passport resource with its ordinary representation contract.
func PassportByIDHandler(lookup func(context.Context, string, string) (int, json.RawMessage, error)) http.HandlerFunc {
	return passportLookupHandler("dppId", lookup)
}

func passportLookupHandler(parameter string, lookup func(context.Context, string, string) (int, json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		representation, invalid := queryRepresentation(req)
		if invalid != nil {
			writeDPPResponse(w, *invalid, nil)
			return
		}
		status, document, err := lookup(req.Context(), pathParam(req, parameter), string(representation))
		writeProtectedDPPRead(w, status, document, err)
	}
}

// PassportPatchHandler uses the ordinary DPP decoding and HTTP representation for a fixed metadata mutation.
func PassportPatchHandler(update func(context.Context, string, []byte) (int, json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if invalid := queryCompressedWriteRepresentation(req, "UPDDPP"); invalid != nil {
			writeDPPResponse(w, *invalid, nil)
			return
		}
		body, err := readRequestBody(w, req)
		if err != nil {
			writeDPPResponse(w, requestBodyErrorResponse("UPDDPP", err), nil)
			return
		}
		if _, err = decodeDPPPatchDocument(body); err != nil {
			writeDPPResponse(w, errorResponse(http.StatusBadRequest, err), nil)
			return
		}
		status, document, err := update(req.Context(), pathParam(req, "dppId"), body)
		writeProtectedDPPMutation(w, status, document, err)
	}
}

func writeProtectedDPPRead(w http.ResponseWriter, status int, document any, err error) {
	if common.IsErrDenied(err) {
		_ = common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied")
		return
	}
	if err != nil {
		writeDPPResponse(w, errorResponse(status, err), nil)
		return
	}
	writeDPPResponse(w, Response(status, document), nil)
}

// ElementLookupHandler preserves the DPP query and normalized element path contract.
func ElementLookupHandler(lookup func(context.Context, string, string, string) (int, json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		representation, invalid := queryRepresentation(req)
		if invalid != nil {
			writeDPPResponse(w, *invalid, nil)
			return
		}
		element := elementIdPathParam(req)
		if err := validateDPPElementPath(element); err != nil {
			writeDPPResponse(w, mapPersistenceError(err, http.StatusBadRequest), nil)
			return
		}
		status, doc, err := lookup(req.Context(), pathParam(req, "dppId"), element, string(representation))
		if len(doc) == 0 {
			writeProtectedDPPRead(w, status, nil, err)
			return
		}
		writeProtectedDPPRead(w, status, doc, err)
	}
}

// ElementPatchHandler uses the published request grammar and compressed scalar response.
func ElementPatchHandler(update func(context.Context, string, string, []byte) (int, json.RawMessage, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if invalid := queryCompressedWriteRepresentation(req, "UPDELEM"); invalid != nil {
			writeDPPResponse(w, *invalid, nil)
			return
		}
		body, err := readRequestBody(w, req)
		if err != nil {
			writeDPPResponse(w, requestBodyErrorResponse("UPDELEM", err), nil)
			return
		}
		element := elementIdPathParam(req)
		value, invalid := decodeDPPElementPatch(element, body)
		if invalid != nil {
			writeDPPResponse(w, *invalid, nil)
			return
		}
		if err := validateDPPElementPath(element); err != nil {
			writeDPPResponse(w, mapPersistenceError(err, http.StatusBadRequest), nil)
			return
		}
		serialized, err := json.Marshal(value)
		if err != nil {
			writeDPPResponse(w, errorResponse(http.StatusBadRequest, fmt.Errorf("DPP-UPDELEM-ENCODE encode element value: %w", err)), nil)
			return
		}
		status, document, err := update(req.Context(), pathParam(req, "dppId"), element, serialized)
		writeProtectedDPPMutation(w, status, document, err)
	}
}

func writeProtectedDPPMutation(w http.ResponseWriter, status int, document json.RawMessage, err error) {
	if common.IsErrDenied(err) {
		_ = common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied")
		return
	}
	if err != nil {
		writeDPPResponse(w, mapPersistenceError(err, status), nil)
		return
	}
	if len(document) == 0 {
		writeDPPResponse(w, Response(status, nil), nil)
		return
	}
	writeDPPResponse(w, Response(status, document), nil)
}

// ReadDPPVersionByIdAndDate handles GET /v1/dppsByIdAndDate/{dppId}.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP response
//   - req: HTTP request containing dppId path, date query, and representation query values
func (r *DPPRepositoryRouter) ReadDPPVersionByIdAndDate(w http.ResponseWriter, req *http.Request) {
	routeDatedPassport(w, req, r.service.ReadDPPVersionByIdAndDate)
}

// DatedPassportHandler uses the ordinary date and representation parsing on the database-backed route.
func DatedPassportHandler(read func(context.Context, string, time.Time, Representation) (ImplResponse, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		routeDatedPassport(w, req, read)
	}
}

func routeDatedPassport(w http.ResponseWriter, req *http.Request, read func(context.Context, string, time.Time, Representation) (ImplResponse, error)) {
	date, err := time.Parse(time.RFC3339Nano, req.URL.Query().Get("date"))
	if err != nil {
		writeDPPResponse(w, errorResponse(http.StatusBadRequest, fmt.Errorf("DPP-READDATE-PARSE parse date query parameter: %w", err)), nil)
		return
	}
	representation, invalid := queryRepresentation(req)
	if invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	response, err := read(req.Context(), pathParam(req, "dppId"), date, representation)
	if common.IsErrDenied(err) {
		writeProtectedDPPMutation(w, http.StatusForbidden, nil, err)
		return
	}
	writeDPPResponse(w, response, err)
}

// ReadDPPIdsByProductIds handles POST /v1/dppsByProductIds.
//
// Parameters:
//   - w: HTTP response writer used to encode the DPP ID search response
//   - req: HTTP request containing product IDs body plus limit and cursor query values
func (r *DPPRepositoryRouter) ReadDPPIdsByProductIds(w http.ResponseWriter, req *http.Request) {
	routeDPPProductIDs(w, req, r.service.ReadDPPIdsByProductIds)
}

// ProductIDsLookupHandler adapts the existing DPP request and response contract to a scoped identifier lookup.
func ProductIDsLookupHandler(lookup func(context.Context, []string, int32, string) ([]string, string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		routeDPPProductIDs(w, req, func(ctx context.Context, request ReadDppIdsByProductIdsRequest, limit int32, cursor string) (ImplResponse, error) {
			ids, next, err := lookup(ctx, request.ProductIds, limitOrDefault(limit), cursor)
			if common.IsErrDenied(err) {
				return ImplResponse{}, err
			}
			if err != nil {
				return mapPersistenceError(err, http.StatusInternalServerError), nil
			}
			return Response(http.StatusOK, DppidSearchResult{Items: ids, Cursor: next}), nil
		})
	}
}

func routeDPPProductIDs(w http.ResponseWriter, req *http.Request, resolve func(context.Context, ReadDppIdsByProductIdsRequest, int32, string) (ImplResponse, error)) {
	var request ReadDppIdsByProductIdsRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxDPPRequestBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeDPPResponse(w, requestBodyDecodeErrorResponse("READIDS", err), nil)
		return
	}
	if err := validateReadDPPIdsRequest(request); err != nil {
		writeDPPResponse(w, errorResponse(http.StatusBadRequest, err), nil)
		return
	}
	limit, invalid := queryReadDPPIDsLimit(req)
	if invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	response, err := resolve(req.Context(), request, limit, req.URL.Query().Get("cursor"))
	if common.IsErrDenied(err) {
		_ = common.WriteErrorResponse(w, errors.New("access denied"), http.StatusForbidden, "Middleware", "Rules", "Denied")
		return
	}
	writeDPPResponse(w, response, err)
}

// ReadDataElement handles GET /v1/dpps/{dppId}/elements/{elementIdPath}.
//
// Parameters:
//   - w: HTTP response writer used to encode the element response
//   - req: HTTP request containing dppId, elementIdPath, and representation values
func (r *DPPRepositoryRouter) ReadDataElement(w http.ResponseWriter, req *http.Request) {
	representation, invalid := queryRepresentation(req)
	if invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	response, err := r.service.ReadDataElement(req.Context(), pathParam(req, "dppId"), elementIdPathParam(req), representation)
	writeDPPResponse(w, response, err)
}

// UpdateDataElement handles PATCH /v1/dpps/{dppId}/elements/{elementIdPath}.
//
// Parameters:
//   - w: HTTP response writer used to encode the element response
//   - req: HTTP request containing dppId, elementIdPath, and replacement element body
func (r *DPPRepositoryRouter) UpdateDataElement(w http.ResponseWriter, req *http.Request) {
	if invalid := queryCompressedWriteRepresentation(req, "UPDELEM"); invalid != nil {
		writeDPPResponse(w, *invalid, nil)
		return
	}
	body, err := readRequestBody(w, req)
	if err != nil {
		writeDPPResponse(w, requestBodyErrorResponse("UPDELEM", err), nil)
		return
	}
	response, err := r.service.UpdateDataElementFromJSON(req.Context(), pathParam(req, "dppId"), elementIdPathParam(req), body)
	writeDPPResponse(w, response, err)
}

func writeDPPResponse(w http.ResponseWriter, response ImplResponse, err error) {
	if err != nil {
		response = errorResponse(http.StatusInternalServerError, err)
	}
	_ = EncodeJSONResponse(response.Body, &response.Code, w)
}
