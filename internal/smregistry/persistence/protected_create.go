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
// Author: Martin Stemmer ( Fraunhofer IESE )

package smregistrypostgresql

import (
	"context"
	"errors"
	"strings"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/jackc/pgx/v5/pgconn"
)

// SetProtectedWriter selects guarded mutations for the global descriptor backend.
func (p *PostgreSQLSMDatabase) SetProtectedWriter(writer *dbpolicy.Writer) {
	p.protectedWriter = writer
}

// UsesProtectedWriter reports whether the backend enforces writes through scoped PostgreSQL operations.
func (p *PostgreSQLSMDatabase) UsesProtectedWriter() bool {
	return p.protectedWriter != nil
}

func (p *PostgreSQLSMDatabase) createProtectedDescriptor(ctx context.Context, descriptor model.SubmodelDescriptor) (model.SubmodelDescriptor, error) {
	if history.MutationRecordingEnabled() {
		return model.SubmodelDescriptor{}, common.NewInternalServerError("SMREG-PROTECTEDCREATE-RECORDING a transactional recorder is required")
	}
	stored, err := p.protectedWriter.CreateGlobalSubmodelDescriptor(ctx, descriptors.FillSubmodelDescriptorCreator(ctx, descriptor))
	return stored, protectedCreateDescriptorError(err)
}

// PutProtectedDescriptor performs the independent global upsert, without falling back to legacy storage.
func (p *PostgreSQLSMDatabase) PutProtectedDescriptor(ctx context.Context, descriptor model.SubmodelDescriptor) (model.SubmodelDescriptor, bool, error) {
	if p.protectedWriter == nil || history.MutationRecordingEnabled() {
		return model.SubmodelDescriptor{}, false, common.NewErrServiceUnavailable("SMREG-PROTECTEDPUT-PROFILE a qualified writer and recording profile are required")
	}
	return p.protectedWriter.PutGlobalSubmodelDescriptor(ctx, descriptor)
}

func protectedCreateDescriptorError(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "23505" && pg.Message == "ENFORCEMENT-SMDESCCREATE-CONFLICT":
			return common.NewErrConflict("Submodel with given id already exists")
		case pg.Code == "P0001" && strings.HasPrefix(pg.Message, "ENFORCEMENT-SMDESCCREATE-WHITESPACE "):
			return &pgconn.PgError{Severity: "ERROR", Code: "23505", Message: `duplicate key value violates unique constraint "ux_smd_id_null_aas"`}
		case pg.Code == "42501":
			return common.NewErrDenied("Submodel Descriptor access not allowed")
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-EMBEDDEDESCCREATE-ENDPOINTS Submodel Descriptor needs at least 1 Endpoint.":
			return common.NewErrBadRequest("SMDESC-VALIDATE-ENDPOINTS Submodel Descriptor needs at least 1 Endpoint.")
		case pg.Code == "22023":
			return common.NewErrBadRequest("SMREG-PROTECTEDCREATE-SHAPE invalid Submodel Descriptor")
		}
	}
	return common.NewInternalServerError("SMREG-PROTECTEDCREATE-EXEC global descriptor registration failed")
}
