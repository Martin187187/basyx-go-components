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

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/evidence"
	"github.com/google/uuid"
)

type artifactIntent struct {
	id       string
	expected evidence.Expected
	versions []string
	stored   string
}

type inspectedArtifact struct {
	Intent        string             `json:"intent"`
	StoredVersion string             `json:"acknowledgedVersion,omitempty"`
	Findings      []evidence.Finding `json:"verifiedVersions"`
}

type inspection struct {
	Attempt       string              `json:"attempt"`
	Scope         string              `json:"scope"`
	ReceiptStatus *int                `json:"receiptStatus"`
	Artifacts     []inspectedArtifact `json:"artifacts"`
}

func inspectEvidence(ctx context.Context, attempt string, out io.Writer) error {
	id, err := uuid.Parse(attempt)
	if err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 || id.String() != attempt {
		return fmt.Errorf("RECORDER-INSPECT-ID canonical attempt UUID required")
	}
	cfg, err := common.LoadConfig(os.Getenv("BASYX_RECORDER_CONFIG"))
	if err != nil {
		return err
	}
	scope, dsn := cfg.ABAC.PolicyScope, strings.TrimSpace(os.Getenv("BASYX_RECORDER_INSPECTOR_DSN"))
	if !cfg.PolicyEnforcementEnabled || scope == "" || dsn == "" {
		return fmt.Errorf("RECORDER-INSPECT-CONFIG dedicated scoped inspector connection required")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	db, err := common.OpenRecorderInspectorPool(ctx, cfg.Postgres, dsn, "recorder-inspection", scope)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	intents, status, err := loadInventory(ctx, db, attempt)
	if err != nil {
		return err
	}
	store, err := history.NewConfiguredEvidenceStore(ctx, cfg.History.Evidence)
	if err != nil {
		return err
	}
	report := inspection{Scope: scope, Attempt: attempt, ReceiptStatus: status, Artifacts: []inspectedArtifact{}}
	for _, i := range intents {
		if i.expected.Bucket != cfg.History.Evidence.Bucket || !withinPrefix(i.expected.Key, cfg.History.Evidence.Prefix) {
			return fmt.Errorf("RECORDER-INSPECT-STORAGE intent is outside configured bucket or prefix")
		}
		code := 0
		if status != nil {
			code = *status
		}
		findings, err := evidence.Reconcile(ctx, store.VersionInventory(), store, attempt, i.id, i.expected, code, i.versions...)
		if err != nil {
			return err
		}
		if len(findings) == 0 {
			findings = []evidence.Finding{{State: "no-verified-version"}}
		}
		report.Artifacts = append(report.Artifacts, inspectedArtifact{Intent: i.id, StoredVersion: i.stored, Findings: findings})
	}
	return json.NewEncoder(out).Encode(report)
}

func withinPrefix(key, prefix string) bool {
	p := strings.Trim(prefix, "/")
	return p == "" || strings.HasPrefix(key, p+"/")
}

func loadInventory(ctx context.Context, db *sql.DB, attempt string) ([]artifactIntent, *int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	q, args, err := goqu.Dialect("postgres").From(goqu.Func("basyx_enforcement.recorder_inspect", attempt)).Select("intent_id", "expected", "stored_version", "status", "catalog_versions").Prepared(true).ToSQL()
	if err != nil {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("RECORDER-INSPECT-QUERY: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var intents []artifactIntent
	var status *int
	found := false
	for rows.Next() {
		found = true
		var id, version sql.NullString
		var raw, catalog []byte
		if err = rows.Scan(&id, &raw, &version, &status, &catalog); err != nil {
			return nil, nil, err
		}
		if !id.Valid {
			continue
		}
		i := artifactIntent{id: id.String, stored: version.String}
		if err = json.Unmarshal(raw, &i.expected); err != nil {
			return nil, nil, err
		}
		if err = json.Unmarshal(catalog, &i.versions); err != nil {
			return nil, nil, err
		}
		intents = append(intents, i)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	if !found {
		return nil, nil, fmt.Errorf("RECORDER-INSPECT-UNKNOWN no attempt visible to this scope")
	}
	return intents, status, tx.Commit()
}
