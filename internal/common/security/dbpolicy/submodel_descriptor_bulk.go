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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/jackc/pgx/v5/pgconn"
)

const submodelDescriptorBulkPath = "/bulk/submodel-descriptors"

// PrepareSubmodelDescriptorBulk binds the verified request to the complete batch before enqueueing.
func (w *Writer) PrepareSubmodelDescriptorBulk(ctx context.Context, method string, descriptors []model.SubmodelDescriptor, ids []string, failure asyncjob.ItemFailure) (func(context.Context) asyncjob.BulkResult, error) {
	if w.rebacEnabled {
		return nil, common.NewErrDenied("DBPOLICY-SMDESCBULK-PROFILE Submodel Descriptor bulk write profile required")
	}
	request := requestEnvelope{Method: method, Path: submodelDescriptorBulkPath}
	if err := w.authorizeEnvelope(ctx, &request); err != nil {
		return nil, err
	}
	allowed, err := w.hasMutationGrant(ctx, request, "basyx_enforcement.submodel_descriptor_bulk_admission")
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, common.NewErrDenied("access denied")
	}
	ids = slices.Clone(ids)
	if failure.StatusCode != 0 {
		return func(context.Context) asyncjob.BulkResult { return asyncjob.FailedAtomicResult(ids, failure) }, nil
	}
	documents, identifiers, encodeFailure := encodeBulkSubmodelInput(method, descriptors, ids)
	if encodeFailure.StatusCode != 0 {
		return func(context.Context) asyncjob.BulkResult { return asyncjob.FailedAtomicResult(ids, encodeFailure) }, nil
	}
	hash := sha256.Sum256(documents)
	request.MutationHash = hex.EncodeToString(hash[:])
	request.Claims, err = freezeBulkClaims(request.Claims)
	if err != nil {
		return nil, err
	}
	return w.submodelDescriptorBulkWorker(request, string(documents), identifiers, ids), nil
}

func encodeBulkSubmodelInput(method string, descriptors []model.SubmodelDescriptor, ids []string) ([]byte, []string, asyncjob.ItemFailure) {
	if method != http.MethodDelete {
		documents, failure := encodeBulkSubmodelDescriptors(descriptors)
		return documents, ids, failure
	}
	normalized := make([]string, len(ids))
	for index, id := range ids {
		normalized[index] = strings.TrimSpace(id)
	}
	documents, err := json.Marshal(normalized)
	if err != nil {
		return nil, normalized, asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SMDESCBULK-MARSHAL invalid batch"}
	}
	return documents, normalized, asyncjob.ItemFailure{}
}

func encodeBulkSubmodelDescriptors(descriptors []model.SubmodelDescriptor) ([]byte, asyncjob.ItemFailure) {
	documents := make([]json.RawMessage, 0, len(descriptors))
	for index, descriptor := range descriptors {
		document, err := canonicalSubmodelDescriptor(descriptor)
		if err != nil {
			return nil, asyncjob.ItemFailure{Index: index, Identifier: descriptor.Id, StatusCode: http.StatusBadRequest, Message: err.Error()}
		}
		documents = append(documents, document)
	}
	raw, err := json.Marshal(documents)
	if err != nil {
		return nil, asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SMDESCBULK-MARSHAL invalid batch"}
	}
	return raw, asyncjob.ItemFailure{}
}

func (w *Writer) submodelDescriptorBulkWorker(request requestEnvelope, raw string, ids, original []string) func(context.Context) asyncjob.BulkResult {
	function := "basyx_enforcement.mutate_submodel_descriptor_bulk"
	if request.Method == http.MethodPost {
		function = "basyx_enforcement.create_submodel_descriptor_bulk"
	}
	return func(ctx context.Context) asyncjob.BulkResult {
		err := w.commitDescriptorBulk(ctx, request, raw, len(ids), function)
		if err != nil {
			return asyncjob.FailedAtomicResult(ids, submodelDescriptorBulkFailure(err, original))
		}
		return asyncjob.SuccessfulAtomicResult()
	}
}

func submodelDescriptorBulkFailure(err error, ids []string) asyncjob.ItemFailure {
	failure := asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SMDESCBULK-FAILED unable to write descriptors"}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return failure
	}
	if index, indexErr := strconv.Atoi(pg.Detail); indexErr == nil && index >= 0 && index < len(ids) {
		failure.Index = index
		failure.Identifier = strings.TrimSpace(ids[index])
		if failure.Identifier == "" {
			failure.Identifier = ids[index]
		}
	}
	switch {
	case pg.Code == "23505" && pg.ConstraintName == "ux_smd_id_null_aas":
		failure.StatusCode, failure.Message = http.StatusConflict, common.NewErrConflict("Submodel with given id already exists").Error()
	case pg.Code == "42501":
		failure.StatusCode, failure.Message = http.StatusForbidden, common.NewErrDenied("Submodel Descriptor access not allowed").Error()
	case pg.Code == "P0002":
		failure.StatusCode, failure.Message = http.StatusNotFound, common.NewErrNotFound("Submodel Descriptor not found").Error()
	case pg.Code == "0A000":
		failure.StatusCode, failure.Message = http.StatusServiceUnavailable, "DBPOLICY-SMDESCBULK-PROFILE unqualified Submodel Descriptor bulk write"
	case pg.Code == "22023":
		failure.StatusCode, failure.Message = http.StatusBadRequest, common.NewErrBadRequest(pg.Message).Error()
	}
	return failure
}
