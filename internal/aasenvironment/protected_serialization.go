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

package aasenvironment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	aastypes "github.com/FriedJannik/aas-go-sdk/types"
	aasapi "github.com/eclipse-basyx/basyx-go-components/internal/aasrepository/api"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/protectedservice"
	smdb "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	aascontroller "github.com/eclipse-basyx/basyx-go-components/pkg/aasrepositoryapi/go"
)

type protectedSerialization struct {
	primary *sql.DB
	reader  *dbpolicy.Reader
}

func mountProtectedSerialization(routes protectedservice.Routes) {
	routes.Runtime.SetGuardedAdmission(http.MethodGet, dbpolicy.SerializationPath, routes.Reader.SerializationAdmission(routes.Control))
	service := &SerializationAPIService{stager: binarycontent.NewStager(routes.Control), protected: &protectedSerialization{primary: routes.Control, reader: routes.Reader}}
	RegisterSerializationAPI(routes.Router, service)
}

func mountStandaloneShellSerialization(routes protectedservice.Routes) {
	route := aascontroller.NewSerializationAPIAPIController(aasapi.NewSerializationAPIAPIService()).Routes()["GenerateSerializationByIds"]
	routes.Runtime.SetGuardedAdmission(route.Method, route.Pattern, routes.Reader.SerializationAdmission(routes.Control))
	routes.Router.Method(route.Method, route.Pattern, routes.Reader.GuardSerializationStub(routes.Control, route.HandlerFunc))
}

func (s *SerializationAPIService) stageProtectedEnvironment(ctx context.Context, request serializationRequest, format serializationFormat) (common.StagedUpload, *serializationPackageParts, error) {
	maximum, err := aasxStagingLimit(ctx)
	if err != nil {
		return nil, nil, err
	}
	snapshot, err := s.protected.reader.OpenSerialization(ctx, s.protected.primary)
	if err != nil {
		return nil, nil, err
	}
	var parts *serializationPackageParts
	if format.aasx {
		specURI, err := url.Parse(format.specURI)
		if err != nil {
			snapshot.Close()
			return nil, nil, err
		}
		parts = &serializationPackageParts{specURI: specURI, seenThumbnailURIs: make(map[string]struct{}), seenSupplementaryURIs: make(map[string]struct{}), snapshotClose: snapshot.Close,
			thumbnailSource: func(ctx context.Context, id string) (*serializationThumbnailPart, string, error) {
				return projectedThumbnailPart(ctx, snapshot, id)
			}}
	}
	staged, err := s.stageSerialization(ctx, maximum, func(destination io.Writer) error {
		return streamProtectedEnvironment(ctx, snapshot, request, format.specContentType, parts, destination)
	})
	if err != nil || parts == nil {
		snapshot.Close()
	}
	return staged, parts, serializationProjectionError(err)
}

func streamProtectedEnvironment(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, request serializationRequest, contentType string, parts *serializationPackageParts, destination io.Writer) error {
	writer, err := newEnvironmentStreamWriter(contentType, destination)
	if err != nil {
		return err
	}
	if err = streamProtectedShells(ctx, snapshot, request.aasIDs, parts, writer); err != nil {
		return err
	}
	if err = streamProtectedSubmodels(ctx, snapshot, request, parts, writer); err != nil {
		return err
	}
	return writer.close()
}

func streamProtectedShells(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, ids []string, parts *serializationPackageParts, writer environmentStreamWriter) error {
	for _, id := range ids {
		document, err := snapshot.ReadShell(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return common.NewErrNotFound("AASREPO-GETAASBYID-AASNOTFOUND Asset Administration Shell with ID '" + id + "' not found")
		}
		if err != nil {
			return err
		}
		shell, err := jsonization.AssetAdministrationShellFromJsonable(document)
		if err != nil {
			return err
		}
		if err = parts.addThumbnail(ctx, shell); err != nil {
			return err
		}
		if err = writer.writeIdentifiable(environmentSectionAssetAdministrationShells, shell); err != nil {
			return err
		}
	}
	return nil
}

func streamProtectedSubmodels(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, request serializationRequest, parts *serializationPackageParts, writer environmentStreamWriter) error {
	var references *conceptDescriptionReferences
	if request.includeConceptDescriptions {
		references = newConceptDescriptionReferences()
	}
	for _, id := range request.submodelIDs {
		model, files, err := readSerializationSubmodel(ctx, snapshot, id, parts != nil)
		if err != nil {
			return err
		}
		if parts != nil {
			err = parts.addSupplementariesWith(ctx, model, func(ctx context.Context, spec *url.URL, location AASXFileElementLocation) (*serializationSupplementaryPart, string, error) {
				return projectedSupplementaryPart(ctx, snapshot, spec, location, files[location.FileElement])
			})
			if err != nil {
				return err
			}
		}
		if err = references.collect(model); err != nil {
			return err
		}
		if err = writer.writeIdentifiable(environmentSectionSubmodels, model); err != nil {
			return err
		}
	}
	return streamSerializationConcepts(ctx, referenceConceptLookup(snapshot), references, writer)
}

func readSerializationSubmodel(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, id string, includeFiles bool) (aastypes.ISubmodel, map[*aastypes.File]string, error) {
	var submodel aastypes.ISubmodel
	var files map[*aastypes.File]string
	err := snapshot.ReadSubmodel(ctx, id, includeFiles, func(tx *sql.Tx) error {
		var readErr error
		if includeFiles {
			submodel, files, readErr = smdb.ReadProtectedSerializationSubmodel(ctx, tx)
		} else {
			submodel, _, readErr = smdb.ReadProtectedSubmodel(ctx, tx, false)
		}
		return readErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, common.NewErrNotFound(id)
	}
	return submodel, files, err
}

func referenceConceptLookup(snapshot *dbpolicy.SerializationSnapshot) conceptDescriptionLookup {
	return func(ctx context.Context, id string) (aastypes.IConceptDescription, error) {
		raw, refs, err := snapshot.ReadConcept(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, common.NewErrNotFound(id)
		}
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err = json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		if refs != nil {
			var list []any
			if err = json.Unmarshal(refs, &list); err != nil {
				return nil, err
			}
			doc["isCaseOf"] = list
		}
		return jsonization.ConceptDescriptionFromJsonable(doc)
	}
}

func projectedThumbnailPart(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, id string) (*serializationThumbnailPart, string, error) {
	var metadata serializationThumbnailMetadata
	maximum := common.AASXLimitsFromContext(ctx).MaxThumbnailSizeBytes
	err := snapshot.StreamThumbnail(ctx, id, func(name, contentType, path string, stream io.Reader) error {
		metadata.fileName, metadata.contentType, metadata.path = name, contentType, path
		return inspectSerializationAttachment(common.NewPayloadLimitReader(stream, maximum, "thumbnail"), &metadata.serializationAttachmentMetadata)
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && metadata.size == 0) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	part, err := buildSerializationThumbnailPart(id, metadata.fileName, metadata.contentType, metadata.path, metadata.preview)
	if err != nil {
		return nil, "", err
	}
	part.Content = nil
	part.SizeBytes = metadata.size
	part.Consume = func(use func(io.Reader) error) error {
		return snapshot.StreamThumbnail(ctx, id, func(_, _, _ string, content io.Reader) error {
			return use(common.NewPayloadLimitReader(content, maximum, "thumbnail"))
		})
	}
	resolvedURI := part.URI.String()
	if !strings.HasPrefix(resolvedURI, serializationAASXSupplementaryRoot+"/") {
		resolvedURI = NormalizeAASXPartURI(part.URI)
	}
	if resolvedURI == "" {
		return nil, "", nil
	}
	return &part, resolvedURI, nil
}

func serializationProjectionError(err error) error {
	if common.IsPostgresErrorCode(err, "0A000") {
		return common.NewErrServiceUnavailable("AASENV-SERIALIZE-PROFILE unqualified serialization representation or policy")
	}
	return err
}

func projectedSupplementaryPart(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, specURI *url.URL, location AASXFileElementLocation, proof string) (*serializationSupplementaryPart, string, error) {
	resolved, managed, ok := resolveInitialSupplementaryReference(location, specURI)
	if !ok {
		return nil, "", nil
	}
	if proof == "" {
		return nil, "", common.NewErrServiceUnavailable("AASENV-SERIALIZESUPPL-PROJECTION File has no authorized storage witness")
	}
	maximum := common.AASXLimitsFromContext(ctx).MaxPartExpandedSizeBytes
	metadata, err := projectedSupplementaryMetadata(ctx, snapshot, location.SubmodelID, proof, maximum)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && metadata.size == 0) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	resolved, contentType, ok := finalizeSupplementaryReference(resolved, managed, metadata, location, specURI)
	if !ok {
		return nil, "", nil
	}
	uri, err := url.Parse(resolved)
	if err != nil {
		return nil, "", err
	}
	location.FileElement.SetValue(&resolved)
	identifier := location.SubmodelID
	return &serializationSupplementaryPart{URI: uri, ContentType: contentType, SizeBytes: metadata.size, Consume: func(use func(io.Reader) error) error {
		return snapshot.StreamAttachment(ctx, identifier, proof, func(_, _ string, _ int64, reader io.Reader) error {
			return use(common.NewPayloadLimitReader(reader, maximum, "supplementary"))
		})
	}}, resolved, nil
}

func projectedSupplementaryMetadata(ctx context.Context, snapshot *dbpolicy.SerializationSnapshot, id, proof string, maximum uint64) (serializationAttachmentMetadata, error) {
	var metadata serializationAttachmentMetadata
	err := snapshot.StreamAttachment(ctx, id, proof, func(name, contentType string, size int64, reader io.Reader) error {
		metadata.contentType, metadata.fileName, metadata.size = contentType, name, size
		return inspectSerializationAttachment(common.NewPayloadLimitReader(reader, maximum, "supplementary"), &metadata)
	})
	return metadata, err
}
