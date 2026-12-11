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
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/doug-martin/goqu/v9"
)

func bindingKeys(manifest []byte, path string) (map[string][]byte, error) {
	var cfg struct {
		Scopes []struct {
			Readers      []string `json:"protectedReaders"`
			Writers      []string `json:"protectedWriters"`
			Recorders    []string `json:"recorders"`
			Managers     []string `json:"managers"`
			DPPReaders   []string `json:"dppReaders"`
			DPPWriters   []string `json:"dppWriters"`
			PolicyAdmins []string `json:"policyAdministrators"`
		} `json:"scopes"`
	}
	if err := json.Unmarshal(manifest, &cfg); err != nil {
		return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-MANIFEST invalid migration manifest")
	}
	var logins []string
	for _, scope := range cfg.Scopes {
		logins = append(logins, scope.Readers...)
		logins = append(logins, scope.Writers...)
		logins = append(logins, scope.Recorders...)
		logins = append(logins, scope.Managers...)
		logins = append(logins, scope.PolicyAdmins...)
		logins = append(logins, scope.DPPReaders...)
		logins = append(logins, scope.DPPWriters...)
	}
	if len(logins) == 0 {
		return nil, nil
	}
	// #nosec G304 G703 -- operator-provisioned local secret file.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-READ cannot read RLS_PV_BINDING_KEYS_PATH")
	}
	var configured map[string]string
	if err := json.Unmarshal(raw, &configured); err != nil || len(configured) != len(logins) {
		return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-MAPPING expected one signing key for each protected service login")
	}
	keys := make(map[string][]byte, len(logins))
	used := make(map[string]bool, len(logins))
	for _, login := range logins {
		key, err := hex.DecodeString(configured[login])
		if err != nil || len(key) != 32 || used[string(key)] {
			return nil, fmt.Errorf("BASYXCFG-REQUESTKEY-INVALID each protected login needs a distinct 32-byte signing key")
		}
		keys[login] = key
		used[string(key)] = true
	}
	return keys, nil
}

func installBindingKeys(ctx context.Context, tx *sql.Tx, manifest []byte, path string) error {
	keys, err := bindingKeys(manifest, path)
	if err != nil || len(keys) == 0 {
		return err
	}
	dialect := goqu.Dialect("postgres")
	q, args, err := dialect.Select(goqu.Func("basyx_enforcement.install_request_crypto")).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-REQUESTKEY-CRYPTO: %w", err)
	}
	rows := make([]goqu.Record, 0, len(keys))
	for login, key := range keys {
		rows = append(rows, goqu.Record{"login_name": login, "secret": key})
	}
	q, args, err = dialect.Insert(goqu.S("basyx_enforcement").Table("request_key")).Rows(rows).Prepared(true).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-REQUESTKEY-INSTALL could not install protected login keys")
	}
	q, args, err = dialect.Select(goqu.Func("basyx_enforcement.record_initial_request_keys")).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-REQUESTKEY-AUDIT could not record the initial key versions")
	}
	q, args, err = dialect.Select(goqu.Func("basyx_enforcement.compile_existing_policies")).ToSQL()
	if err == nil {
		_, err = tx.ExecContext(ctx, q, args...)
	}
	if err != nil {
		return fmt.Errorf("BASYXCFG-REQUESTKEY-POLICY: %w", err)
	}
	return nil
}
