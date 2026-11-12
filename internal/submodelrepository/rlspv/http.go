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

package rlspv

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/go-chi/chi/v5"
)

var errBadRequest = errors.New("RLS-PV-HTTP-BADREQUEST")

// NewHandler is the read-only database authorization profile of the Submodel Repository.
func NewHandler(store *Store, verifier *auth.OIDC) http.Handler {
	router := chi.NewRouter()
	router.Use(verifier.Middleware)
	handler := readHandler{store: store}
	const submodel = "/submodels/{submodelIdentifier}"
	const elements = submodel + "/submodel-elements"
	router.Get("/submodels", handler.listSubmodels)
	router.Get(submodel, handler.getSubmodel)
	router.Get(elements, handler.listElements)
	router.Get(elements+"/$query", handler.queryElements(false))
	router.Get(elements+"/$count", handler.queryElements(true))
	router.Get(elements+"/{idShortPath}", handler.getElement)
	return router
}

type readHandler struct{ store *Store }

func (h readHandler) listSubmodels(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) != 0 {
		respond(w, r, nil, errBadRequest)
		return
	}
	result, err := h.store.ListSubmodels(r.Context())
	respond(w, r, page(result), err)
}

func (h readHandler) getSubmodel(w http.ResponseWriter, r *http.Request) {
	result, err := h.submodel(r)
	respond(w, r, result, err)
}

func (h readHandler) listElements(w http.ResponseWriter, r *http.Request) {
	submodel, err := h.submodel(r)
	respond(w, r, page(submodel.Elements), err)
}

func (h readHandler) getElement(w http.ResponseWriter, r *http.Request) {
	submodel, err := h.submodel(r)
	if err != nil {
		respond(w, r, nil, err)
		return
	}
	result, err := elementByPath(submodel.Elements, chi.URLParam(r, "idShortPath"))
	respond(w, r, result, err)
}

func (h readHandler) submodel(r *http.Request) (Submodel, error) {
	if len(r.URL.Query()) != 0 {
		return Submodel{}, errBadRequest
	}
	id, err := requestSubmodelID(r)
	if err != nil {
		return Submodel{}, err
	}
	return h.store.GetSubmodel(r.Context(), id)
}

func (h readHandler) queryElements(count bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := requestSubmodelID(r)
		if err != nil {
			respond(w, r, nil, err)
			return
		}
		filter, err := parseFilter(r)
		if err != nil {
			respond(w, r, nil, err)
			return
		}
		filter.SubmodelID = id
		if count {
			total, err := h.store.CountElements(r.Context(), filter)
			respond(w, r, map[string]int64{"count": total}, err)
			return
		}
		result, err := h.store.QueryElements(r.Context(), filter)
		respond(w, r, page(result), err)
	}
}

func requestSubmodelID(r *http.Request) (string, error) {
	id, err := base64.RawURLEncoding.DecodeString(chi.URLParam(r, "submodelIdentifier"))
	if err != nil || len(id) == 0 || len(id) > 2048 || !utf8.Valid(id) {
		return "", errBadRequest
	}
	return string(id), nil
}

func parseFilter(r *http.Request) (Filter, error) {
	values := r.URL.Query()
	for name, entries := range values {
		if (name != "idShort" && name != "minValue") || len(entries) != 1 {
			return Filter{}, errBadRequest
		}
	}
	filter := Filter{IDShort: values.Get("idShort")}
	if len(filter.IDShort) > 128 {
		return filter, errBadRequest
	}
	if raw, present := values["minValue"]; present {
		value, err := strconv.ParseFloat(raw[0], 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return filter, errBadRequest
		}
		filter.MinValue = &value
	}
	return filter, nil
}

func elementByPath(nodes []*Node, path string) (*Node, error) {
	parts := strings.Split(path, ".")
	if path == "" || len(path) > 2048 || len(parts) > 32 {
		return nil, errBadRequest
	}
	for index, part := range parts {
		node := nodeByName(nodes, part)
		if node == nil {
			return nil, ErrNotFound
		}
		if index == len(parts)-1 {
			return node, nil
		}
		children, ok := node.Value.([]*Node)
		if !ok {
			return nil, ErrNotFound
		}
		nodes = children
	}
	return nil, ErrNotFound
}

func nodeByName(nodes []*Node, name string) *Node {
	for _, node := range nodes {
		if node.IDShort == name {
			return node
		}
	}
	return nil
}

func page(result any) map[string]any {
	return map[string]any{"result": result, "paging_metadata": map[string]any{}}
}

func respond(w http.ResponseWriter, r *http.Request, result any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		status, code := responseError(err)
		if status == http.StatusServiceUnavailable {
			slog.ErrorContext(r.Context(), "protected read failed", "error.code", code, "error", err)
		}
		http.Error(w, code, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err = json.NewEncoder(w).Encode(result); err != nil {
		slog.ErrorContext(r.Context(), "response encoding failed", "error.code", "RLS-PV-HTTP-ENCODE", "error", err)
	}
}

func responseError(err error) (int, string) {
	switch {
	case errors.Is(err, errBadRequest):
		return http.StatusBadRequest, errBadRequest.Error()
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized, ErrUnauthorized.Error()
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, ErrNotFound.Error()
	case errors.Is(err, ErrTooLarge):
		return http.StatusRequestEntityTooLarge, ErrTooLarge.Error()
	default:
		return http.StatusServiceUnavailable, "RLS-PV-HTTP-UNAVAILABLE"
	}
}
