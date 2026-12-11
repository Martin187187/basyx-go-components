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
	"database/sql"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"time"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

func (b *ConceptDescriptionBackend) projectedConcept(ctx context.Context, id string) (map[string]any, jsontext.Value, int64, error) {
	raw, references, revision, err := b.protectedReader.ReadConceptDescription(ctx, b.db, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil, 0, common.NewErrNotFound("Concept description with the given ID does not exist")
	case common.IsPostgresErrorCode(err, "0A000"):
		return nil, nil, 0, common.NewErrServiceUnavailable("CDREPO-GCDBYID-PROJECTION unqualified Concept Description representation")
	case err != nil:
		return nil, nil, 0, fmt.Errorf("CDREPO-GCDBYID-READ: %w", err)
	}
	header, err := decodeProjectedConceptHeader(raw)
	return header, references, revision, err
}

func decodeProjectedConceptHeader(raw []byte) (map[string]any, error) {
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, common.NewInternalServerError("CDREPO-READ-HEADER " + err.Error())
	}
	if name, ok := header["idShort"].(string); ok {
		applyConceptDescriptionIDShortMask(header, sql.NullString{String: name, Valid: true})
	}
	return header, nil
}

func (b *ConceptDescriptionBackend) readProtectedConcept(ctx context.Context, id string) (types.IConceptDescription, error) {
	header, refs, revision, err := b.projectedConcept(ctx, id)
	if err != nil {
		return nil, err
	}
	if refs != nil {
		var list []any
		if err := json.Unmarshal(refs, &list); err != nil {
			return nil, common.NewInternalServerError("CDREPO-GCDBYID-REFERENCES " + err.Error())
		}
		header["isCaseOf"] = list
	}
	return observedConcept(ctx, id, header, revision)
}

// ProjectConceptResponse returns the signed PostgreSQL representation when this backend uses a protected reader.
func (b *ConceptDescriptionBackend) ProjectConceptResponse(ctx context.Context, id string) (map[string]any, bool, error) {
	if b.protectedReader == nil {
		return nil, false, nil
	}
	header, refs, revision, err := b.projectedConcept(ctx, id)
	if err != nil {
		return nil, true, err
	}
	cd, err := observedConcept(ctx, id, header, revision)
	if err != nil {
		return nil, true, err
	}
	response, err := encodeConceptProjection(cd, refs)
	return response, true, err
}

func encodeConceptProjection(cd types.IConceptDescription, refs jsontext.Value) (map[string]any, error) {
	response, err := jsonization.ToJsonable(cd)
	if err != nil {
		return nil, common.NewInternalServerError("CDREPO-GCDBYID-ENCODE " + err.Error())
	}
	if refs != nil {
		if err = refs.Canonicalize(jsontext.AllowInvalidUTF8(true)); err != nil {
			return nil, common.NewInternalServerError("CDREPO-GCDBYID-REFERENCES " + err.Error())
		}
		response["isCaseOf"] = refs
	}
	return response, nil
}

// ProjectConceptPage returns the normal model representation for each row selected by the fixed collection read.
func (b *ConceptDescriptionBackend) ProjectConceptPage(ctx context.Context, limit int32, cursor, name string, references []auth.ReferenceSelector, created, updated time.Time) ([]map[string]any, string, error) {
	selection := dbpolicy.ConceptPageSelection{ShortName: name, Created: created.UTC().Truncate(time.Microsecond), Updated: updated.UTC().Truncate(time.Microsecond)}
	for _, ref := range references {
		doc, err := jsonization.ToJsonable(ref.Reference)
		if err != nil {
			return nil, "", fmt.Errorf("CDREPO-PAGE-SELECTOR: %w", err)
		}
		switch ref.Field {
		case "$cd#isCaseOf":
			selection.IsCaseOf = doc
		case "$cd#embeddedDataSpecifications.dataSpecification":
			selection.DataSpecification = doc
		default:
			return nil, "", fmt.Errorf("CDREPO-PAGE-SELECTOR unsupported reference field")
		}
	}
	result := make([]map[string]any, 0)
	next, err := b.protectedReader.ReadConceptPage(ctx, b.db, limit, cursor, selection, func(raw, refs []byte) error {
		header, err := decodeProjectedConceptHeader(raw)
		if err != nil {
			return err
		}
		cd, err := jsonization.ConceptDescriptionFromJsonable(header)
		if err != nil {
			return fmt.Errorf("CDREPO-PAGE-MODEL: %w", err)
		}
		doc, err := encodeConceptProjection(cd, refs)
		if err == nil {
			result = append(result, doc)
		}
		return err
	})
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("CDREPO-PAGE-PROJECTION unqualified Concept Description collection")
	}
	return result, next, err
}

// ProjectConceptRecentChanges returns only the authorized identifier and timestamps.
func (b *ConceptDescriptionBackend) ProjectConceptRecentChanges(ctx context.Context, limit int32, cursor string, created, updated time.Time) ([]model.ConceptDescriptionRecentChange, string, error) {
	changes, next, err := b.protectedReader.ReadConceptRecentChanges(ctx, b.db, limit, cursor, created, updated)
	if common.IsPostgresErrorCode(err, "0A000") {
		return nil, "", common.NewErrServiceUnavailable("CDREPO-RECENT-PROJECTION unqualified Concept Description recent-changes policy or representation")
	}
	if err != nil {
		return nil, "", err
	}
	result := make([]model.ConceptDescriptionRecentChange, 0, len(changes))
	for _, change := range changes {
		result = append(result, model.ConceptDescriptionRecentChange{
			Id: change.ID, RecentChange: model.RecentChange{CreatedAt: change.CreatedAt, UpdatedAt: change.UpdatedAt},
		})
	}
	return result, next, nil
}
