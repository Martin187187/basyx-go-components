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
	"database/sql"
	"errors"

	"github.com/FriedJannik/aas-go-sdk/types"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	smdb "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	elements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
)

// ReadLinkedSubmodel checks the enclosing Shell, its physical link and the target Submodel in one snapshot.
func (s *AssetAdministrationShellDatabase) ReadLinkedSubmodel(ctx context.Context, shell, target string, representation dbpolicy.LinkedRepresentation) (dbpolicy.LinkedSubmodel, error) {
	return s.protectedReader.ReadLinkedSubmodel(ctx, s.db, shell, target, representation)
}

// WithLinkedElement binds a shared projection to the authorized Shell and normalized link.
func (s *AssetAdministrationShellDatabase) WithLinkedElement(ctx context.Context, shell, target, element, level string, read func(context.Context)) (dbpolicy.LinkedDisposition, error) {
	return s.protectedReader.WithLinkedElement(ctx, s.db, shell, target, element, level, read)
}

// ReadLinkedPaths projects only paths visible through this Shell, in the same snapshot as its target revision.
func (s *AssetAdministrationShellDatabase) ReadLinkedPaths(ctx context.Context, shell, target, level string) ([]string, dbpolicy.LinkedDisposition, error) {
	paths := []string{}
	var revision int64
	err := s.protectedReader.ReadLinkedProjection(ctx, s.db, shell, target, dbpolicy.LinkedPaths, level, "", func(tx *sql.Tx) error {
		return smdb.ReadProtectedRootPaths(ctx, tx, &paths, &revision)
	})
	if err != nil {
		return nil, dbpolicy.LinkedProjectionDisposition(err), err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, target), revision)
	return paths, dbpolicy.LinkedTargetVisible, nil
}

// ReadLinkedValue observes the projected target revision only after the parent, membership and target checks succeed.
func (s *AssetAdministrationShellDatabase) ReadLinkedValue(ctx context.Context, shell, target, level, extent string) (map[string]any, dbpolicy.LinkedDisposition, error) {
	var value map[string]any
	var revision int64
	err := s.protectedReader.ReadLinkedProjection(ctx, s.db, shell, target, dbpolicy.LinkedValue, level, extent, func(tx *sql.Tx) error {
		var err error
		value, revision, err = smdb.ReadProtectedSubmodelValue(ctx, tx)
		return err
	})
	if err != nil {
		return nil, dbpolicy.LinkedProjectionDisposition(err), err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, target), revision)
	return value, dbpolicy.LinkedTargetVisible, nil
}

// ReadLinkedFull reads the full Submodel under the independently authorized Shell relationship.
func (s *AssetAdministrationShellDatabase) ReadLinkedFull(ctx context.Context, shell, target, level, extent string) (types.ISubmodel, dbpolicy.LinkedDisposition, error) {
	var model types.ISubmodel
	var revision int64
	err := s.protectedReader.ReadLinkedProjection(ctx, s.db, shell, target, dbpolicy.LinkedFull, level, extent, func(tx *sql.Tx) error {
		var err error
		model, revision, err = smdb.ReadProtectedSubmodel(ctx, tx, false)
		return err
	})
	if err != nil {
		return nil, dbpolicy.LinkedProjectionDisposition(err), err
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, target), revision)
	return model, dbpolicy.LinkedTargetVisible, nil
}

// LinkedElementPage holds the projected results and the public continuation.
type LinkedElementPage struct {
	Elements   []types.ISubmodelElement
	Values     []map[string]any
	Metadata   []map[string]any
	References []types.IReference
	Paths      []string
	Next       string
}

// ReadLinkedElementPage reuses the bounded element projection after verifying Shell membership.
func (s *AssetAdministrationShellDatabase) ReadLinkedElementPage(ctx context.Context, shell, target string, representation dbpolicy.LinkedRepresentation, level, extent, cursor string, limit int32) (LinkedElementPage, error) {
	if limit == 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	var result LinkedElementPage
	err := s.protectedReader.ReadLinkedElementPage(ctx, s.db, shell, target, representation, level, extent, cursor, int(limit), func(tx *sql.Tx) error {
		var err error
		switch representation {
		case dbpolicy.LinkedElementFull:
			result.Elements, result.Next, err = elements.ReadProtectedFullElementPage(ctx, tx, target)
		case dbpolicy.LinkedElementValue:
			result.Values, result.Next, err = smdb.ReadProtectedElementValuePage(ctx, tx, target)
		case dbpolicy.LinkedElementMetadata:
			result.Metadata, result.Next, err = elements.ReadProtectedElementMetadataPage(ctx, tx, target)
		case dbpolicy.LinkedElementReference:
			result.References, result.Next, err = elements.ReadProtectedElementReferencePage(ctx, tx, target)
		case dbpolicy.LinkedElementPaths:
			var revision int64
			result.Paths = []string{}
			err = smdb.ReadProtectedElementPathsPage(ctx, tx, &result.Paths, &result.Next, &revision)
			if err == nil {
				conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, target), revision)
			}
		}
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		err = common.NewErrNotFound(target)
	} else if common.IsPostgresErrorCode(err, "0A000") {
		err = common.NewErrServiceUnavailable("SMREPO-ADDRESSEDPATHS-UNQUALIFIED unsupported path policy or structure")
	}
	return result, err
}
