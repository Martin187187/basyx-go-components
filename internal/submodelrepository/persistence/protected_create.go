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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/jackc/pgx/v5/pgconn"
)

// CreateAdmission supplies the same writer's scoped check for the collection POST.
func (s *SubmodelDatabase) CreateAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasRepositoryCreateGrant
}

// PutAdmission supplies the same writer's scoped check for the addressed Submodel PUT.
func (s *SubmodelDatabase) PutAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasResourceMutationGrant
}

// LinkedPutAdmission supplies the same writer's scoped check for the linked Submodel PUT.
func (s *SubmodelDatabase) LinkedPutAdmission() func(context.Context) (bool, error) {
	if s.protectedWriter == nil {
		return nil
	}
	return s.protectedWriter.HasLinkedSubmodelPutGrant
}

// PutProtectedLinkedSubmodel persists a typed Submodel and its signed Shell membership.
func (s *SubmodelDatabase) PutProtectedLinkedSubmodel(ctx context.Context, shell string, model types.ISubmodel) (PutSubmodelResult, error) {
	if s.protectedWriter == nil {
		return PutSubmodelResult{}, common.NewErrServiceUnavailable("AASREPO-PUTSMBYID-WRITER qualified protected writer required")
	}
	return s.putProtectedSubmodelGraph(ctx, model, func(raw string) (bool, bool, error) {
		if invalid := s.verifySubmodelWithElements(model, "SMREPO-PUTSM"); invalid != nil {
			if err := s.protectedWriter.VerifyLinkedSubmodelPutShell(ctx, shell, model.ID(), raw); err != nil {
				return false, false, err
			}
			return false, false, invalid
		}
		return s.protectedWriter.PutLinkedSubmodel(ctx, shell, model.ID(), raw)
	})
}

func (s *SubmodelDatabase) putProtectedSubmodel(ctx context.Context, model types.ISubmodel) (PutSubmodelResult, error) {
	return s.putProtectedSubmodelGraph(ctx, model, func(raw string) (bool, bool, error) {
		return s.protectedWriter.PutSubmodel(ctx, model.ID(), raw)
	})
}

func (s *SubmodelDatabase) putProtectedSubmodelGraph(ctx context.Context, model types.ISubmodel,
	write func(string) (bool, bool, error),
) (PutSubmodelResult, error) {
	if history.MutationRecordingEnabled() {
		return PutSubmodelResult{}, common.NewErrServiceUnavailable("SMREPO-PUTSM-RECORDING a qualified recorder is required")
	}
	body, err := jsonization.ToJsonable(model)
	if err != nil {
		return PutSubmodelResult{}, common.NewErrBadRequest("SMREPO-PUTSM-MODEL " + err.Error())
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return PutSubmodelResult{}, common.NewErrBadRequest("SMREPO-PUTSM-ENCODE " + err.Error())
	}
	updated, changed, err := write(string(raw))
	if err != nil {
		return PutSubmodelResult{}, err
	}
	if !updated {
		auth.FillReBACCreator(ctx, model)
	}
	return PutSubmodelResult{IsUpdate: updated, Changed: changed}, nil
}

func (s *SubmodelDatabase) createProtectedSubmodel(ctx context.Context, model types.ISubmodel) error {
	if history.MutationRecordingEnabled() {
		return fmt.Errorf("SMREPO-PROTECTEDCREATE-RECORDING a qualified recorder is required")
	}
	auth.FillReBACCreator(ctx, model)
	body, err := jsonization.ToJsonable(model)
	if err != nil {
		return common.NewErrBadRequest("SMREPO-PROTECTEDCREATE-MODEL " + err.Error())
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return common.NewErrBadRequest("SMREPO-PROTECTEDCREATE-ENCODE " + err.Error())
	}
	revision, err := s.protectedWriter.CreateResource(ctx, dbpolicy.SubmodelCollection, model.ID(), string(raw))
	if err != nil {
		return protectedCreateError(err)
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindSubmodel, model.ID()), revision)
	return nil
}

func protectedCreateError(err error) error {
	if conflict := mapCreateSubmodelInsertError(err); conflict != nil {
		return conflict
	}
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) {
		switch dbErr.Code {
		case "42501":
			return common.NewErrDenied("SMREPO-PROTECTEDCREATE-DENIED create denied under the active policy")
		case "0A000", "22001", "22023", "22P02":
			return common.NewErrBadRequest("SMREPO-PROTECTEDCREATE-SHAPE unsupported Submodel shape for the protected CREATE profile")
		}
	}
	return common.NewInternalServerError("SMREPO-PROTECTEDCREATE-EXEC " + err.Error())
}
