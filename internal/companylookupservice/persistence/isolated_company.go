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

package companylookuppostgresql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
)

var companyDialect = goqu.Dialect(common.Dialect)

func companyLookupError(step string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows), common.IsPostgresErrorCode(err, "P0002"):
		return common.NewErrNotFound("Company Descriptor not found")
	case common.IsPostgresUniqueViolation(err):
		return common.NewErrConflict("ROI-COMDESC-INSERT-CONFLICT Company Descriptor with given domain already exists")
	case common.IsPostgresErrorCode(err, "22023"):
		return common.NewErrBadRequest("COMPANYLOOKUP-" + step + " " + err.Error())
	default:
		return common.NewInternalServerError("COMPANYLOOKUP-" + step + " " + err.Error())
	}
}

func companyProjection(document []byte) (model.CompanyDescriptor, error) {
	var descriptor model.CompanyDescriptor
	err := json.Unmarshal(document, &descriptor)
	if err != nil {
		return descriptor, companyLookupError("PROJECTED-DECODE", err)
	}
	return descriptor, nil
}

func (p *PostgreSQLCompanyLookupDatabase) readIsolatedCompany(ctx context.Context, domain string) (model.CompanyDescriptor, error) {
	query, args, err := companyDialect.From(goqu.Func("basyx_enforcement.company_lookup_read", domain)).
		Select("document", "resource_revision").Prepared(true).ToSQL()
	if err != nil {
		return model.CompanyDescriptor{}, companyLookupError("POINT-QUERY", err)
	}
	var document []byte
	var revision int64
	err = p.readDB(ctx).QueryRowContext(ctx, query, args...).Scan(&document, &revision)
	if err != nil {
		return model.CompanyDescriptor{}, companyLookupError("POINT-READ", err)
	}
	conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindCompanyDescriptor, domain), revision)
	return companyProjection(document)
}

func (p *PostgreSQLCompanyLookupDatabase) isolatedCompanyExists(ctx context.Context, domain string) (bool, error) {
	query, args, err := companyDialect.Select(goqu.Func("basyx_enforcement.company_lookup_exists", domain)).Prepared(true).ToSQL()
	if err != nil {
		return false, companyLookupError("EXISTS-QUERY", err)
	}
	var exists bool
	err = p.db.QueryRowContext(ctx, query, args...).Scan(&exists)
	return exists, companyLookupError("EXISTS-READ", err)
}

func (p *PostgreSQLCompanyLookupDatabase) listIsolatedCompanies(ctx context.Context, limit int32, cursor, name, assetID string) ([]model.CompanyDescriptor, string, error) {
	if limit <= 0 {
		limit = common.DefaultPageLimit(ctx)
	}
	query, args, err := companyDialect.From(goqu.Func("basyx_enforcement.company_lookup_page", limit,
		companyOptional(cursor, cursor != ""), companyOptional(strings.ToLower(name), strings.TrimSpace(name) != ""),
		companyOptional(assetID, strings.TrimSpace(assetID) != ""))).
		Select("document", "next_cursor").Order(goqu.C("page_slot").Asc()).Prepared(true).ToSQL()
	if err != nil {
		return nil, "", companyLookupError("PAGE-QUERY", err)
	}
	rows, err := p.readDB(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", companyLookupError("PAGE-READ", err)
	}
	defer func() { _ = rows.Close() }()
	return scanIsolatedCompanyPage(rows)
}

func companyOptional(value string, present bool) any {
	if !present {
		return nil
	}
	return value
}

func scanIsolatedCompanyPage(rows *sql.Rows) ([]model.CompanyDescriptor, string, error) {
	result := []model.CompanyDescriptor{}
	var next sql.NullString
	for rows.Next() {
		var document []byte
		if err := rows.Scan(&document, &next); err != nil {
			return nil, "", companyLookupError("PAGE-SCAN", err)
		}
		if next.Valid {
			break
		}
		item, err := companyProjection(document)
		if err != nil {
			return nil, "", err
		}
		result = append(result, item)
	}
	return result, next.String, companyLookupError("PAGE-SCAN", rows.Err())
}

func companyMutationDocument(company model.CompanyDescriptor) (string, error) {
	if err := model.AssertCompanyDescriptorRequired(company); err != nil {
		return "", common.NewErrBadRequest(err.Error())
	}
	if err := model.AssertCompanyDescriptorConstraints(company); err != nil {
		return "", common.NewErrBadRequest(err.Error())
	}
	data, err := company.ToJsonable()
	if err != nil {
		return "", companyLookupError("MUTATE-ENCODE", err)
	}
	encoded, err := json.Marshal(data)
	return string(encoded), companyLookupError("MUTATE-ENCODE", err)
}

type companyMutationResult struct {
	document []byte
	previous int64
	current  sql.NullInt64
}

func mutateIsolatedCompany(ctx context.Context, tx *sql.Tx, operation, domain string, document any, apply bool) (companyMutationResult, error) {
	var result companyMutationResult
	query, args, err := companyDialect.From(goqu.Func("basyx_enforcement.company_lookup_mutate", operation, domain, document, apply)).
		Select("document", "previous_revision", "resource_revision").Prepared(true).ToSQL()
	if err == nil {
		err = tx.QueryRowContext(ctx, query, args...).Scan(&result.document, &result.previous, &result.current)
	}
	return result, companyLookupError("MUTATE-DB", err)
}

func (p *PostgreSQLCompanyLookupDatabase) createIsolatedCompany(ctx context.Context, company model.CompanyDescriptor) (model.CompanyDescriptor, error) {
	document, err := companyMutationDocument(company)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.CompanyDescriptor{}, companyLookupError("CREATE-TX", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := mutateIsolatedCompany(ctx, tx, "create", company.Domain, document, true)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	stored, err := companyProjection(result.document)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	if err = tx.Commit(); err != nil {
		return model.CompanyDescriptor{}, companyLookupError("CREATE-COMMIT", err)
	}
	conditional.RecordCreated(ctx, conditional.Ref(conditional.KindCompanyDescriptor, company.Domain), result.current.Int64)
	return stored, nil
}

func (p *PostgreSQLCompanyLookupDatabase) replaceIsolatedCompany(ctx context.Context, company model.CompanyDescriptor) (model.CompanyDescriptor, error) {
	document, err := companyMutationDocument(company)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return model.CompanyDescriptor{}, companyLookupError("REPLACE-TX", err)
	}
	defer func() { _ = tx.Rollback() }()
	target := conditional.Ref(conditional.KindCompanyDescriptor, company.Domain)
	if conditional.EvaluatesPreconditions(ctx) {
		locked, lockErr := mutateIsolatedCompany(ctx, tx, "replace", company.Domain, document, false)
		if lockErr != nil {
			return model.CompanyDescriptor{}, lockErr
		}
		if err = conditional.CheckProtectedPut(ctx, target, true, locked.previous); err != nil {
			return model.CompanyDescriptor{}, err
		}
	}
	result, err := mutateIsolatedCompany(ctx, tx, "replace", company.Domain, document, true)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	stored, err := companyProjection(result.document)
	if err != nil {
		return model.CompanyDescriptor{}, err
	}
	return stored, conditional.CommitProtectedPut(ctx, tx, target, true, result.previous, result.current.Int64)
}

func (p *PostgreSQLCompanyLookupDatabase) deleteIsolatedCompany(ctx context.Context, domain string) error {
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return companyLookupError("DELETE-TX", err)
	}
	target := conditional.Ref(conditional.KindCompanyDescriptor, domain)
	return conditional.CommitProtectedDelete(ctx, tx, target, func(apply bool) (int64, error) {
		result, err := mutateIsolatedCompany(ctx, tx, "delete", domain, nil, apply)
		return result.previous, err
	})
}
