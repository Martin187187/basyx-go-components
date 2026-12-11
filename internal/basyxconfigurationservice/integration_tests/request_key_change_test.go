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

package integration_tests

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/basyxconfigurationservice/sequences"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/stretchr/testify/require"
)

func TestConfigurationChangesProtectedRequestKey(t *testing.T) {
	if standbyAdminDSN == "" {
		t.Skip("external PostgreSQL fixture has no dedicated physical standby; standard Compose includes one")
	}
	standby, err := url.Parse(standbyAdminDSN)
	require.NoError(t, err)
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "identifier_data"))
	cfg, publisher, _, oldReader := guardedReadFixtureAt(t, f, standby, false)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(identifierPolicy), "before-key-change")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	query := identifierQuery(t, "model:A", "model:B", "model:C")
	checkIdentifierPage(t, postIdentifierPage(ctx, oldReader, "all", query, ""), []string{"model:A", "model:B"}, "model:C")
	standby.Path = f.url.Path
	replacement := verifyRequestKeyRotation(ctx, t, f, standby, oldReader, query)
	t.Setenv("RLS_PV_BINDING_KEY_FILE", replacement)
	newReader, err := dbpolicy.OpenReader(t.Context(), cfg, "submodelrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, newReader.Close()) })
	restarted := guardedTestRouter(t, f, publisher, newReader, false)
	checkIdentifierPage(t, postIdentifierPage(ctx, restarted, "all", query, ""), []string{"model:A", "model:B"}, "model:C")
	verifyRequestKeyRevocation(ctx, t, f, standby, restarted, query)
	verifyRequestKeyEvents(t, f)
}

func verifyRequestKeyRotation(ctx context.Context, t *testing.T, f *scopeFixture, standby *url.URL, oldReader http.Handler, query string) string {
	t.Helper()
	admin := standbyDB(t, standby)
	key := keyFile(t, nil)
	wrongScope := keyChangeFile(t, "beta", f.protected, 1, key)
	_, err := sequences.ChangeRequestBindingKey(ctx, requestKeyOperator(f), wrongScope)
	require.ErrorContains(t, err, "BASYXCFG-REQUESTKEY-SCOPE")
	rotation := keyChangeFile(t, "alpha", f.protected, 1, key)
	unprivileged := requestKeyOperator(f)
	unprivileged.Postgres.DSN = policyProcessDSN(f, f.protected)
	_, err = sequences.ChangeRequestBindingKey(ctx, unprivileged, rotation)
	require.ErrorContains(t, err, "BASYXCFG-REQUESTKEY-SCOPE")
	replayControl(ctx, t, admin, "pg_wal_replay_pause")
	t.Cleanup(func() { replayControl(context.WithoutCancel(ctx), t, admin, "pg_wal_replay_resume") })
	require.Eventually(t, func() bool {
		var state string
		return readRow(t, admin, dialect.Select(goqu.Func("pg_get_wal_replay_pause_state")), &state) == nil && state == "paused"
	}, 5*time.Second, 25*time.Millisecond)
	runKeyChangeProcess(t, f, rotation)
	assertKeyVersion(t, f, rotation, 2)
	blocked := postIdentifierPage(ctx, oldReader, "all", query, "")
	require.Equal(t, http.StatusServiceUnavailable, blocked.Code, blocked.Body.String())
	require.NotContains(t, blocked.Body.String(), "model:A")
	replayControl(ctx, t, admin, "pg_wal_replay_resume")
	waitForFixtureReplay(t, f.db, standby)
	requireRejectedKey(ctx, t, oldReader, query)
	return key
}

func verifyRequestKeyRevocation(ctx context.Context, t *testing.T, f *scopeFixture, standby *url.URL, reader http.Handler, query string) {
	t.Helper()
	oldKey := keyFile(t, f.testReadKey)
	_, err := sequences.ChangeRequestBindingKey(ctx, requestKeyOperator(f), keyChangeFile(t, "alpha", f.protected, 2, oldKey))
	require.ErrorContains(t, err, "BASYXCFG-REQUESTKEY-REUSED")
	revocation := keyChangeFile(t, "alpha", f.protected, 2, "")
	assertKeyVersion(t, f, revocation, 3)
	assertKeyVersion(t, f, revocation, 3)
	waitForFixtureReplay(t, f.db, standby)
	requireRejectedKey(ctx, t, reader, query)
}

func keyFile(t *testing.T, key []byte) string {
	t.Helper()
	if key == nil {
		key = make([]byte, 32)
		_, err := rand.Read(key)
		require.NoError(t, err)
	}
	return privateFile(t, t.TempDir(), "binding.key", []byte(hex.EncodeToString(key)))
}

func keyChangeFile(t *testing.T, scopeName, login string, prior int64, replacement string) string {
	t.Helper()
	spec := map[string]any{"scope": scopeName, "login": login, "expectedVersion": prior}
	if replacement == "" {
		spec["revoke"] = true
	} else {
		spec["replacementKeyFile"] = replacement
	}
	raw, err := json.Marshal(spec)
	require.NoError(t, err)
	return privateFile(t, t.TempDir(), "key-change.json", raw)
}

func requestKeyOperator(f *scopeFixture) *common.Config {
	return &common.Config{PolicyEnforcementEnabled: true, Postgres: common.PostgresConfig{DSN: f.url.String()}}
}

func runKeyChangeProcess(t *testing.T, f *scopeFixture, path string) {
	t.Helper()
	// #nosec G204 -- The executable was built from this checkout and the command reads a test-owned file.
	cmd := exec.CommandContext(t.Context(), processBinary(t, "basyxconfigurationservice"), "-change-request-binding-key", path)
	cmd.Env = append(os.Environ(), "POSTGRES_DSN="+f.url.String(), "RLS_PV_ENABLED=true")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
}

func assertKeyVersion(t *testing.T, f *scopeFixture, path string, wanted int64) {
	t.Helper()
	version, err := sequences.ChangeRequestBindingKey(t.Context(), requestKeyOperator(f), path)
	require.NoError(t, err)
	require.Equal(t, wanted, version)
}

func requireRejectedKey(ctx context.Context, t *testing.T, reader http.Handler, query string) {
	t.Helper()
	response := postIdentifierPage(ctx, reader, "all", query, "")
	require.False(t, response.Code >= 200 && response.Code < 300, response.Body.String())
	require.NotContains(t, response.Body.String(), "model:A")
}

func verifyRequestKeyEvents(t *testing.T, f *scopeFixture) {
	t.Helper()
	table := dialect.From("basyx_enforcement.request_key_event")
	query, args, err := table.Select("operation").Where(goqu.Ex{"scope_name": "alpha", "login_name": f.protected}).
		Order(goqu.C("key_version").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var events []string
	for rows.Next() {
		var operation string
		require.NoError(t, rows.Scan(&operation))
		events = append(events, operation)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"install", "rotate", "revoke"}, events)
	var count int64
	require.Error(t, readRow(t, f.service(t, f.protected, "alpha"), table.Select(goqu.COUNT("*")), &count))
}
