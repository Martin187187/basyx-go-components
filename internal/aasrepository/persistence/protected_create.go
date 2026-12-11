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

// Package persistence contains the implementation of the AssetAdministrationShellRepositoryDatabase interface using PostgreSQL as the underlying database.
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
	jsoniter "github.com/json-iterator/go"
)

// SetProtectedWriter routes qualified Shell mutations through the authenticated database writer.
func (s *AssetAdministrationShellDatabase) SetProtectedWriter(writer *dbpolicy.Writer) {
	s.protectedWriter = writer
}

// UsesProtectedWriter reports whether Shell mutations use the restricted database login.
func (s *AssetAdministrationShellDatabase) UsesProtectedWriter() bool {
	return s.protectedWriter != nil
}

func (s *AssetAdministrationShellDatabase) deleteProtectedShell(ctx context.Context, id string) error {
	if history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("AASREPO-PROTECTEDDELETE-RECORDING a transactional recorder is required")
	}
	err := s.protectedWriter.DeleteResource(ctx, dbpolicy.ShellCollection, id)
	if common.IsErrNotFound(err) {
		return common.NewErrNotFound("AASREPO-DELAAS-AASNOTFOUND Asset Administration Shell with ID '" + id + "' not found")
	}
	return err
}

func (s *AssetAdministrationShellDatabase) createProtectedShell(ctx context.Context, aas types.IAssetAdministrationShell) error {
	if history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("AASREPO-PROTECTEDCREATE-RECORDING a transactional recorder is required")
	}
	if err := s.verifyAssetAdministrationShell(aas, "AASREPO-NEWAAS"); err != nil {
		return err
	}
	auth.FillReBACCreator(ctx, aas)
	raw, err := common.JsonStringFromJsonableObject(jsoniter.ConfigCompatibleWithStandardLibrary, aas)
	if err != nil {
		return common.NewErrBadRequest("AASREPO-PROTECTEDCREATE-ENCODE " + err.Error())
	}
	revision, err := s.protectedWriter.CreateResource(ctx, dbpolicy.ShellCollection, aas.ID(), *raw)
	if err != nil {
		return protectedShellCreateError(err)
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindAAS, aas.ID()), revision)
	return nil
}

func (s *AssetAdministrationShellDatabase) putProtectedShell(ctx context.Context, id string, aas types.IAssetAdministrationShell) (bool, error) {
	if history.MutationRecordingEnabled() {
		return false, common.NewErrServiceUnavailable("AASREPO-PUTAAS-RECORDING a transactional recorder is required")
	}
	raw, err := common.JsonStringFromJsonableObject(jsoniter.ConfigCompatibleWithStandardLibrary, aas)
	if err != nil {
		return false, common.NewErrBadRequest("AASREPO-PUTAAS-ENCODE " + err.Error())
	}
	isUpdate, err := s.protectedWriter.PutShell(ctx, id, *raw)
	if err == nil && !isUpdate {
		auth.FillReBACCreator(ctx, aas)
	}
	return isUpdate, err
}

func (s *AssetAdministrationShellDatabase) putProtectedAssetInformation(ctx context.Context, id string, assetInformation types.IAssetInformation) error {
	if history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("AASREPO-PUTASSETINFO-RECORDING a transactional recorder is required")
	}
	if err := s.verifyAssetInformationReplacement(assetInformation); err != nil {
		return err
	}
	raw, err := common.JsonStringFromJsonableObject(jsoniter.ConfigCompatibleWithStandardLibrary, assetInformation)
	if err != nil {
		return common.NewErrBadRequest("AASREPO-PUTASSETINFO-ENCODE " + err.Error())
	}
	return s.protectedWriter.PutShellAssetInformation(ctx, id, *raw)
}

func protectedShellCreateError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "23505" && pg.ConstraintName == "aas_aas_id_key":
			return common.NewErrConflict("AASREPO-NEWAAS-CONFLICT AAS with given id already exists")
		case pg.Code == "42501":
			return common.NewErrDenied("AASREPO-PROTECTEDCREATE-DENIED Shell creation is not permitted")
		case pg.Code == "0A000":
			return common.NewErrServiceUnavailable("AASREPO-PROTECTEDCREATE-PROFILE Shell creation requires a qualified policy and representation")
		case pg.Code == "22023" && pg.Message == "ENFORCEMENT-CREATESHELL-REFERENCE-KEYS":
			return common.NewErrBadRequest("AASREPO-NEWAAS-CREATE-SUBMODELREFNOKEYS reference must contain at least one key")
		case pg.Code == "22023":
			return common.NewErrBadRequest("AASREPO-PROTECTEDCREATE-SHAPE invalid Shell")
		}
	}
	return common.NewInternalServerError("AASREPO-PROTECTEDCREATE-EXEC " + err.Error())
}

func (s *AssetAdministrationShellDatabase) appendProtectedReference(ctx context.Context, id string, ref types.IReference) error {
	if history.MutationRecordingEnabled() {
		return common.NewErrServiceUnavailable("AASREPO-APPENDREF-RECORDING a transactional recorder is required")
	}
	if err := s.verifyReference(ref, "AASREPO-NEWSMREFINAAS-VERIFY"); err != nil {
		return err
	}
	raw, err := common.JsonStringFromJsonableObject(jsoniter.ConfigCompatibleWithStandardLibrary, ref)
	if err != nil {
		return common.NewErrBadRequest("AASREPO-APPENDREF-ENCODE " + err.Error())
	}
	return mapShellReferenceAppendError(s.protectedWriter.AppendShellReference(ctx, id, *raw), id, ref)
}

func mapShellReferenceAppendError(err error, id string, ref types.IReference) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return err
	}
	switch {
	case pg.Code == "P0002" && pg.Message == "ENFORCEMENT-APPENDREF-MISSING":
		return common.NewErrNotFound("AASREPO-NEWSMREFINAAS-AASNOTFOUND Asset Administration Shell with ID '" + id + "' not found")
	case pg.Code == "23505" && pg.Message == "ENFORCEMENT-APPENDREF-DUPLICATE" && len(ref.Keys()) > 0:
		return common.NewErrConflict("AASREPO-NEWSMREFINAAS-CONFLICT Submodel reference to Submodel with ID '" + ref.Keys()[0].Value() + "' already exists in Asset Administration Shell with ID '" + id + "'")
	case pg.Code == "42501":
		return common.NewErrDenied("AASREPO-APPENDREF-DENIED Shell reference creation is not permitted")
	case pg.Code == "0A000":
		return common.NewErrServiceUnavailable("AASREPO-APPENDREF-PROFILE Shell reference append requires a qualified policy and reference")
	case pg.Code == "22023" && pg.Message == "ENFORCEMENT-APPENDREF-KEYLESS":
		return common.NewInternalServerError("AASREPO-NEWSMREFINAAS-BUILDKEYS reference must contain at least one key")
	default:
		return common.NewInternalServerError("AASREPO-APPENDREF-EXEC reference append failed")
	}
}
