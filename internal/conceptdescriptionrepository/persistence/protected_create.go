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

package persistence

import (
	"context"
	"errors"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/jackc/pgx/v5/pgconn"
)

// SetProtectedWriter connects direct mutations to the scoped database operations.
func (b *ConceptDescriptionBackend) SetProtectedWriter(writer *dbpolicy.Writer) {
	b.protectedWriter = writer
}

func (b *ConceptDescriptionBackend) createProtectedConcept(ctx context.Context, cd types.IConceptDescription) error {
	if history.MutationRecordingEnabled() {
		return common.NewInternalServerError("CDREPO-PROTECTEDCREATE-RECORDING a transactional recorder is required")
	}
	auth.FillReBACCreator(ctx, cd)
	raw, err := conceptDescriptionToJSONString(cd)
	if err != nil {
		return err
	}
	revision, err := b.protectedWriter.CreateResource(ctx, dbpolicy.ConceptCollection, cd.ID(), raw)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			switch {
			case pg.Code == "23505" && pg.ConstraintName == "concept_description_pkey":
				return common.NewErrConflict("Concept description with the given ID already exists - use PUT for Replacement")
			case pg.Code == "42501":
				return common.NewErrDenied("CDREPO-PROTECTEDCREATE-DENIED create denied under the active policy")
			case pg.Code == "22023":
				return common.NewErrBadRequest("CDREPO-PROTECTEDCREATE-SHAPE invalid concept description")
			}
		}
		return common.NewInternalServerError("CDREPO-PROTECTEDCREATE-EXEC " + err.Error())
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindConceptDescription, cd.ID()), revision)
	return nil
}

func (b *ConceptDescriptionBackend) putProtectedConcept(ctx context.Context, cd types.IConceptDescription) (bool, error) {
	if history.MutationRecordingEnabled() {
		return false, common.NewInternalServerError("CDREPO-PROTECTEDPUT-RECORDING a transactional recorder is required")
	}
	raw, err := conceptDescriptionToJSONString(cd)
	if err != nil {
		return false, err
	}
	existed, err := b.protectedWriter.PutConcept(ctx, cd.ID(), raw, cd.IDShort())
	if err == nil && !existed {
		auth.FillReBACCreator(ctx, cd)
	}
	return existed, err
}
