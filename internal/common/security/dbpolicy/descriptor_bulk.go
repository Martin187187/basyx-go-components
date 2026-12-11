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
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/asyncjob"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

const shellDescriptorBulkPath = "/bulk/shell-descriptors"

// PrepareShellDescriptorBulk seals the verified submitting request and
// its normalized documents before they leave the request goroutine.
func (w *Writer) PrepareShellDescriptorBulk(ctx context.Context, method string, descriptors []model.AssetAdministrationShellDescriptor, ids []string, failure asyncjob.ItemFailure, dtr bool) (func(context.Context) asyncjob.BulkResult, error) {
	cfg, configured := common.ConfigFromContext(ctx)
	if !configured || w.rebacEnabled || (dtr && !cfg.General.DiscoveryIntegration) {
		return nil, common.NewErrDenied("DBPOLICY-SHELLDESCBULK-PROFILE descriptor bulk write profile required")
	}
	request := requestEnvelope{Method: method, Path: shellDescriptorBulkPath,
		DescriptorCreate: &shellDescriptorCreateProfile{Discovery: cfg.General.DiscoveryIntegration, DTR: dtr}}
	if err := w.authorizeEnvelope(ctx, &request); err != nil {
		return nil, err
	}
	admitted, err := w.hasMutationGrant(ctx, request, "basyx_enforcement.shell_descriptor_bulk_admission")
	if err != nil {
		return nil, err
	}
	if !admitted {
		return nil, common.NewErrDenied("access denied")
	}
	ids = slices.Clone(ids)
	if failure.StatusCode != 0 {
		return func(context.Context) asyncjob.BulkResult { return asyncjob.FailedAtomicResult(ids, failure) }, nil
	}
	documents, failure := encodeBulkInput(method, descriptors, ids)
	if failure.StatusCode != 0 {
		return func(context.Context) asyncjob.BulkResult { return asyncjob.FailedAtomicResult(ids, failure) }, nil
	}
	hash := sha256.Sum256(documents)
	request.MutationHash = hex.EncodeToString(hash[:])
	request.Claims, err = freezeBulkClaims(request.Claims)
	if err != nil {
		return nil, err
	}
	raw := string(documents)
	return func(worker context.Context) asyncjob.BulkResult {
		return w.executeShellDescriptorBulk(worker, request, raw, ids)
	}, nil
}

func encodeBulkInput(method string, descriptors []model.AssetAdministrationShellDescriptor, ids []string) ([]byte, asyncjob.ItemFailure) {
	if method != http.MethodDelete {
		return encodeBulkDescriptors(descriptors)
	}
	body, err := json.Marshal(ids)
	if err != nil {
		return nil, asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SHELLDESCBULK-MARSHAL invalid batch"}
	}
	return body, asyncjob.ItemFailure{}
}

func encodeBulkDescriptors(descriptors []model.AssetAdministrationShellDescriptor) ([]byte, asyncjob.ItemFailure) {
	documents := make([]json.RawMessage, 0, len(descriptors))
	for index, descriptor := range descriptors {
		document, err := canonicalShellDescriptor(descriptor)
		if err != nil {
			return nil, asyncjob.ItemFailure{Index: index, Identifier: descriptor.Id, StatusCode: http.StatusBadRequest, Message: err.Error()}
		}
		documents = append(documents, document)
	}
	raw, err := json.Marshal(documents)
	if err != nil {
		return nil, asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SHELLDESCBULK-MARSHAL invalid batch"}
	}
	return raw, asyncjob.ItemFailure{}
}

func freezeBulkClaims(original auth.Claims) (auth.Claims, error) {
	raw, err := json.Marshal(original)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLDESCBULK-ENCODECLAIMS: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var claims auth.Claims
	if err := decoder.Decode(&claims); err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLDESCBULK-DECODECLAIMS: %w", err)
	}
	return claims, nil
}

func (w *Writer) executeShellDescriptorBulk(ctx context.Context, request requestEnvelope, raw string, ids []string) asyncjob.BulkResult {
	fn := "basyx_enforcement.mutate_shell_descriptor_bulk"
	if request.Method == http.MethodPost {
		fn = "basyx_enforcement.create_shell_descriptor_bulk"
	}
	err := w.commitDescriptorBulk(ctx, request, raw, len(ids), fn)
	if err != nil {
		failure := shellDescriptorBulkFailure(err, ids)
		return asyncjob.FailedAtomicResult(ids, failure)
	}
	return asyncjob.SuccessfulAtomicResult()
}

func (w *Writer) commitDescriptorBulk(ctx context.Context, request requestEnvelope, raw string, size int, fn string) error {
	tx, err := w.beginBound(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	query, args, err := goqu.Dialect(common.Dialect).Select(goqu.Func(fn, raw)).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("DBPOLICY-DESCBULK-QUERY: %w", err)
	}
	var count int
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return err
	}
	if count != size {
		return fmt.Errorf("DBPOLICY-DESCBULK-RESULT wrote %d descriptors, expected %d", count, size)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("DBPOLICY-DESCBULK-COMMIT: %w", err)
	}
	return nil
}

func shellDescriptorBulkFailure(err error, ids []string) asyncjob.ItemFailure {
	failure := asyncjob.ItemFailure{StatusCode: http.StatusInternalServerError, Message: "DBPOLICY-SHELLDESCBULK-FAILED unable to create descriptors"}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return failure
	}
	if index, indexErr := strconv.Atoi(pg.Detail); indexErr == nil && index >= 0 && index < len(ids) {
		failure.Index = index
		failure.Identifier = ids[index]
	}
	switch {
	case pg.Code == "23505" && pg.ConstraintName == "aas_descriptor_id_key":
		failure.StatusCode, failure.Message = http.StatusConflict, common.NewErrConflict("AAS with given id already exists").Error()
	case pg.Code == "42501":
		failure.StatusCode, failure.Message = http.StatusForbidden, common.NewErrDenied("AAS Descriptor access not allowed").Error()
	case pg.Code == "P0002":
		failure.StatusCode, failure.Message = http.StatusNotFound, common.NewErrNotFound("AAS Descriptor not found").Error()
	case pg.Code == "22023":
		failure.StatusCode, failure.Message = http.StatusBadRequest, pg.Message
	}
	return failure
}
