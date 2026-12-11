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
	"fmt"
	"io"

	aastypes "github.com/FriedJannik/aas-go-sdk/types"
	aasx "github.com/aas-core-works/aas-package3-golang/v2"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/binarycontent"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
)

func (s *protectedEnvironmentUpload) importFilePackage(ctx context.Context, file io.ReadSeeker, reader *aasx.PackageRead, spec *aasx.Part, environment aastypes.IEnvironment) error {
	limits := common.AASXLimitsFromContext(ctx)
	thumbnails, err := packageThumbnailParts(reader, spec, environment, limits.MaxThumbnailSizeBytes)
	if err != nil {
		return err
	}
	files, err := packageFileParts(reader, spec, environment, limits.MaxPartExpandedSizeBytes)
	if err != nil {
		return err
	}
	raw, err := s.canonicalDocument(environment)
	if err != nil {
		return err
	}
	if len(files)+len(thumbnails) == 0 {
		return s.writer.ImportEnvironment(ctx, file, raw)
	}
	return s.writer.ImportEnvironmentFiles(ctx, file, raw, append(thumbnails, files...), limits)
}

type packageTarget struct {
	identifier string
	path       string
}

func packageFileParts(reader *aasx.PackageRead, spec *aasx.Part, environment aastypes.IEnvironment, maximum uint64) ([]dbpolicy.EnvironmentFilePart, error) {
	relationships, err := specSupplementaryRelationships(reader, spec)
	if err != nil {
		return nil, err
	}
	locations := make(map[string][]AASXFileElementLocation)
	for _, location := range CollectAASXFileElementLocations(environment) {
		if target := supplementaryMatchTarget(location.FileValue, spec.URI); target != "" {
			locations[target] = append(locations[target], location)
		}
	}
	claimed := make(map[packageTarget]bool)
	var parts []dbpolicy.EnvironmentFilePart
	for _, relationship := range relationships {
		supplementary := relationship.Supplementary
		target := normalizePartURI(supplementary.URI)
		matches := locations[target]
		if len(matches) == 0 {
			continue
		}
		digest, digestErr := digestAASXPart(supplementary, maximum, "supplementary")
		if digestErr != nil {
			return nil, fmt.Errorf("AASENV-DIGESTSUPPL-READ %w", digestErr)
		}
		for _, match := range matches {
			location := packageTarget{match.SubmodelID, match.IDShortPath}
			if claimed[location] {
				return nil, common.NewErrServiceUnavailable("AASENV-ENVUPLOAD-PARTDUPLICATE repeated supplementary target requires qualification")
			}
			claimed[location] = true
			parts = append(parts, packageFilePart(supplementary, match, digest, maximum))
		}
	}
	return parts, nil
}

func packageFilePart(part *aasx.Part, location AASXFileElementLocation, digest binarycontent.ContentDigest, maximum uint64) dbpolicy.EnvironmentFilePart {
	contentType := ""
	if declared := location.FileElement.ContentType(); declared != nil {
		contentType = *declared
	}
	return dbpolicy.EnvironmentFilePart{
		Identifier: location.SubmodelID, Kind: "file", ElementPath: location.IDShortPath, Digest: digest.Digest, Size: digest.Size,
		Declaration: binarycontent.UploadDeclaration{
			FileName: supplementaryUploadName(part, location), ContentTypes: []string{contentType, part.ContentType},
		},
		Open: func() (io.ReadCloser, error) { return openLimitedAASXPart(part, maximum, "supplementary") },
	}
}

func packageThumbnailParts(reader *aasx.PackageRead, spec *aasx.Part, environment aastypes.IEnvironment, maximum uint64) ([]dbpolicy.EnvironmentFilePart, error) {
	byURI, packageThumbnail, err := resolveAASXThumbnailParts(reader, spec)
	if err != nil {
		return nil, err
	}
	known := make(map[*aasx.Part]binarycontent.ContentDigest)
	var parts []dbpolicy.EnvironmentFilePart
	for _, shell := range environment.AssetAdministrationShells() {
		part, resolved := resolveAASXThumbnailPartForAAS(shell, reader, spec.URI, byURI, packageThumbnail)
		if part == nil {
			continue
		}
		digest, exists := known[part]
		if !exists {
			digest, err = digestAASXPart(part, maximum, "thumbnail")
			if err != nil {
				return nil, fmt.Errorf("AASENV-VALIDATETHUMB-LIMIT %w", err)
			}
			known[part] = digest
		}
		parts = append(parts, dbpolicy.EnvironmentFilePart{
			Identifier: shell.ID(), Kind: "thumbnail", Digest: digest.Digest, Size: digest.Size,
			Declaration: thumbnailUploadDeclaration(shell, part, resolved),
			Open:        func() (io.ReadCloser, error) { return openLimitedAASXPart(part, maximum, "thumbnail") },
		})
	}
	return parts, nil
}
