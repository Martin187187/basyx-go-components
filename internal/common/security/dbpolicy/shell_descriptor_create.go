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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/jackc/pgx/v5/pgconn"
)

type shellDescriptorCreateProfile struct {
	Discovery    bool `json:"discovery"`
	DTR          bool `json:"dtr"`
	Relationship bool `json:"relationship"`
	Readback     bool `json:"readback"`
}

// CreateShellDescriptor registers one descriptor and its configured Discovery links.
func (w *Writer) CreateShellDescriptor(ctx context.Context, descriptor model.AssetAdministrationShellDescriptor) (model.AssetAdministrationShellDescriptor, error) {
	cfg, configured := common.ConfigFromContext(ctx)
	_, derived := auth.ReBACSourceFromContext(ctx)
	if !configured || derived {
		return model.AssetAdministrationShellDescriptor{}, common.NewErrDenied("DBPOLICY-SHELLDESCCREATE-TARGET verified direct Shell Descriptor creation required")
	}
	raw, err := canonicalShellDescriptor(descriptor)
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, err
	}
	hash := sha256.Sum256(raw)
	profile := w.shellDescriptorCreateProfile(ctx, cfg)
	request := requestEnvelope{Method: http.MethodPost, Path: auth.ShellDescriptorCollection, Identifier: descriptor.Id,
		MutationHash: hex.EncodeToString(hash[:]), DescriptorCreate: profile}
	tx, err := w.beginOperation(ctx, request, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, err
	}
	defer func() { _ = tx.Rollback() }()
	return commitShellDescriptorCreate(ctx, tx, descriptor.Id, string(raw))
}

func (w *Writer) shellDescriptorCreateProfile(ctx context.Context, cfg *common.Config) *shellDescriptorCreateProfile {
	return &shellDescriptorCreateProfile{
		Discovery: cfg.General.DiscoveryIntegration, DTR: descriptors.IncludeAASDescriptorCreatedAt(ctx),
		Relationship: w.rebacEnabled, Readback: w.rebacEnabled || !descriptors.CanSkipPostInsertReadback(ctx),
	}
}

func canonicalShellDescriptor(descriptor model.AssetAdministrationShellDescriptor) ([]byte, error) {
	document, err := descriptor.ToJsonable()
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-ENCODE: %w", err)
	}
	children := make([]json.RawMessage, 0, len(descriptor.SubmodelDescriptors))
	for _, child := range descriptor.SubmodelDescriptors {
		raw, err := canonicalSubmodelDescriptor(child)
		if err != nil {
			return nil, err
		}
		children = append(children, raw)
	}
	if len(children) != 0 {
		document["submodelDescriptors"] = children
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-MARSHAL: %w", err)
	}
	return raw, nil
}

func commitShellDescriptorCreate(ctx context.Context, tx *sql.Tx, id, raw string) (model.AssetAdministrationShellDescriptor, error) {
	q, args, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.create_shell_descriptor", raw)).
		Select("document", "current_revision").Prepared(true).ToSQL()
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-QUERY: %w", err)
	}
	var document []byte
	var revision int64
	if err = tx.QueryRowContext(ctx, q, args...).Scan(&document, &revision); err != nil {
		return model.AssetAdministrationShellDescriptor{}, shellDescriptorCreateError(err)
	}
	stored, err := model.DecodeStoredAssetAdministrationShellDescriptor(document)
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-DECODE: %w", err)
	}
	if stored.Id != id || revision <= 0 {
		return model.AssetAdministrationShellDescriptor{}, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-RESULT expected a stored descriptor and revision")
	}
	if err = tx.Commit(); err != nil {
		return model.AssetAdministrationShellDescriptor{}, fmt.Errorf("DBPOLICY-SHELLDESCCREATE-COMMIT: %w", err)
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindAASDescriptor, id), revision)
	return stored, nil
}

func shellDescriptorCreateError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			if pg.ConstraintName == "aas_descriptor_id_key" {
				return common.NewErrConflict("AASREG-INSERTAASDESC-CONFLICT AAS with given id already exists")
			}
		case "42501":
			return common.NewErrDenied("AASREG-INSERTAASDESC-DENIED AAS Descriptor access not allowed")
		case "0A000":
			return common.NewErrServiceUnavailable("AASREG-INSERTAASDESC-PROFILE unsupported Shell Descriptor CREATE policy")
		case "22023":
			return common.NewErrBadRequest(pg.Message)
		}
	}
	return fmt.Errorf("DBPOLICY-SHELLDESCCREATE-EXEC: %w", err)
}
