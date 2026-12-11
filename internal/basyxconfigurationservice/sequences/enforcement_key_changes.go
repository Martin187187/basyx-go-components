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

package sequences

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
)

type requestKeyChange struct {
	Scope           string `json:"scope"`
	Login           string `json:"login"`
	ExpectedVersion int64  `json:"expectedVersion"`
	ReplacementFile string `json:"replacementKeyFile"`
	Revoke          bool   `json:"revoke"`
}

// ChangeRequestBindingKey records a versioned key replacement or revocation on a converted primary.
func ChangeRequestBindingKey(ctx context.Context, cfg *common.Config, changePath string) (int64, error) {
	if !cfg.PolicyEnforcementEnabled {
		return 0, fmt.Errorf("BASYXCFG-REQUESTKEY-FLAG migrated enforcement mode is required")
	}
	change, err := readRequestKeyChange(changePath)
	if err != nil {
		return 0, err
	}
	replacement, err := readReplacementRequestKey(changePath, change)
	if err != nil {
		return 0, err
	}
	db, err := common.OpenPostgres(ctx, cfg.Postgres, "basyxconfigurationservice")
	if err != nil {
		return 0, err
	}
	defer func() { _ = db.Close() }()
	if err = common.ValidateSchemaVersionContext(ctx, db, common.CURRENT_DATABASE_VERSION); err != nil {
		return 0, err
	}
	q, args, err := goqu.Dialect("postgres").Select(goqu.Func("basyx_enforcement.change_request_key",
		change.Scope, change.Login, change.ExpectedVersion, goqu.Cast(goqu.V(replacement), "bytea"))).Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("BASYXCFG-REQUESTKEY-CHANGEQUERY could not build key change request")
	}
	var version int64
	if err = db.QueryRowContext(ctx, q, args...).Scan(&version); err != nil {
		return 0, requestKeyChangeError(err)
	}
	return version, nil
}

func readRequestKeyChange(path string) (requestKeyChange, error) {
	// #nosec G304 G703 -- operator-supplied path to the key change specification.
	raw, err := os.ReadFile(path)
	if err != nil {
		return requestKeyChange{}, fmt.Errorf("BASYXCFG-REQUESTKEY-READCHANGE cannot read key change configuration")
	}
	var change requestKeyChange
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid(raw) || decoder.Decode(&change) != nil || strings.TrimSpace(change.Scope) == "" ||
		strings.TrimSpace(change.Login) == "" || len(change.Login) > 63 || change.ExpectedVersion < 1 ||
		change.Revoke == (strings.TrimSpace(change.ReplacementFile) != "") {
		return requestKeyChange{}, fmt.Errorf("BASYXCFG-REQUESTKEY-INPUT supply a scope, login, expected version and either a replacement key file or revocation")
	}
	return change, nil
}

func readReplacementRequestKey(changePath string, change requestKeyChange) ([]byte, error) {
	if change.Revoke {
		return nil, nil
	}
	path := change.ReplacementFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(changePath), path)
	}
	// #nosec G304 G703 -- operator-supplied path to a private signing key file.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-READREPLACEMENT cannot read replacement key file")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != sha256.Size {
		return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-INVALID expected a 32-byte hexadecimal signing key")
	}
	return key, nil
}

func requestKeyChangeError(err error) error {
	switch {
	case common.IsPostgresErrorCode(err, "23505"):
		return fmt.Errorf("BASYXCFG-REQUESTKEY-REUSED replacement key has already been used")
	case common.IsPostgresErrorCode(err, "40001"):
		return fmt.Errorf("BASYXCFG-REQUESTKEY-STALE expected current key version and a new key state")
	case common.IsPostgresErrorCode(err, "42501"):
		return fmt.Errorf("BASYXCFG-REQUESTKEY-SCOPE operation requires a configuration credential and a protected login in the nominated scope")
	case common.IsPostgresErrorCode(err, "55000"):
		return fmt.Errorf("BASYXCFG-REQUESTKEY-STATE key changes require a migrated primary")
	default:
		return fmt.Errorf("BASYXCFG-REQUESTKEY-CHANGE could not change the protected login key")
	}
}
