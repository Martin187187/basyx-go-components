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
	"database/sql"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type policyDatabasePools struct {
	reader []string
	writer []string
}

func TestProtectedRepositoryPoolsRequireTheControllerDatabase(t *testing.T) {
	t.Parallel()
	first, second := newFixture(t), newFixture(t)
	firstPools := configurePolicyDatabasePools(t, first)
	secondPools := configurePolicyDatabasePools(t, second)
	base := []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "REBAC_ENABLED=false", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"ABAC_MANAGEMENT_API_ENABLED=false", "BASYX_HISTORY_MODE=off", "GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, t.TempDir(), "trust.json", []byte("[]")), "POSTGRES_DSN=" + policyProcessDSN(first, first.reader)}
	for _, name := range []string{"aasrepositoryservice", "aasenvironmentservice", "submodelrepositoryservice"} {
		bin := processBinary(t, name)
		assertRepositoryDatabaseStartupError(t, bin, append(slices.Clone(base), secondPools.reader...), "DB-ENFORCEMENT-IDENTITY-MISMATCH")
		mixedWriter := append(slices.Clone(base), firstPools.reader...)
		assertRepositoryDatabaseStartupError(t, bin, append(mixedWriter, secondPools.writer...), "DB-ENFORCEMENT-IDENTITY-MISMATCH")
		if name == "submodelrepositoryservice" {
			ordinaryReader := append(slices.Clone(base), "POSTGRES_READER_DSN="+policyProcessDSN(first, first.reader))
			ordinaryReader = append(ordinaryReader, firstPools.reader...)
			assertRepositoryDatabaseStartupError(t, bin, ordinaryReader, "SMREPO-ENFORCEMENT-REPLICA")
		}
		positive := append(slices.Clone(base), firstPools.reader...)
		startPolicyService(t, bin, append(positive, firstPools.writer...))
	}
	assertRepositoryPoolsReconnect(t, first)
}

func TestProtectedRepositoryRejectsUnqualifiedEventWorkersBeforeOpeningPools(t *testing.T) {
	t.Parallel()
	for _, service := range []struct{ name, code string }{
		{"aasrepositoryservice", "AASREPO-ENFORCEMENT-PROFILE"},
		{"aasenvironmentservice", "AASENV-ENFORCEMENT-PROFILE"},
		{"submodelrepositoryservice", "SMREPO-ENFORCEMENT-EVENTS"},
	} {
		t.Run(service.name, func(t *testing.T) {
			bin := processBinary(t, service.name)
			base := []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "ABAC_POLICY_FILE_IMPORT=never", "BASYX_HISTORY_MODE=off",
				"POSTGRES_DSN=postgres://unused@127.0.0.1:1/unused", "GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false"}
			feed := append(slices.Clone(base), "BASYX_EVENTING_FEED_ENABLED=true", "BASYX_EVENTING_ENABLED=false")
			assertRepositoryDatabaseStartupError(t, bin, feed, service.code)
			transport := append(slices.Clone(base), "BASYX_EVENTING_FEED_ENABLED=false", "BASYX_EVENTING_ENABLED=true",
				"BASYX_EVENTING_OUTBOX_ENABLED=true", "BASYX_EVENTING_SINKS=mqtt", "BASYX_EVENTING_MQTT_BROKER=mqtt://127.0.0.1:1",
				"BASYX_EVENTING_MQTT_CLIENT_ID=policy-test-client", "BASYX_EVENTING_MQTT_SINK_ID=policy-test-sink")
			assertRepositoryDatabaseStartupError(t, bin, transport, service.code)
		})
	}
}

func configurePolicyDatabasePools(t *testing.T, f *scopeFixture) policyDatabasePools {
	t.Helper()
	keys := f.installReadKeys(t, f.protected, f.old)
	for _, name := range []string{"restrict_policy_follower", "isolated_admin_publisher"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	scopes := f.split()
	scopes[0].Controllers, scopes[0].Readers = []string{f.reader}, nil
	scopes[0].ProtectedReaders, scopes[0].ProtectedWriters = []string{f.protected}, []string{f.old}
	scopes[0].StartupPublisher = f.alpha
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(allowedProcessPolicy), "pool-fixture")
	require.NoError(t, err)
	dir := t.TempDir()
	return policyDatabasePools{
		reader: []string{"RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected),
			"RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected]))},
		writer: []string{"RLS_PV_PROTECTED_WRITER_DSN=" + policyProcessDSN(f, f.old),
			"RLS_PV_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.old]))},
	}
}

func assertRepositoryDatabaseStartupError(t *testing.T, binary string, env []string, code string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// #nosec G204 -- The test builds the local service binary.
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append(append(os.Environ(), env...), "SERVER_HOST=127.0.0.1", "SERVER_PORT=0")
	output, err := cmd.CombinedOutput()
	require.Error(t, err, string(output))
	require.Contains(t, string(output), code)
}

func assertRepositoryPoolsReconnect(t *testing.T, f *scopeFixture) {
	t.Helper()
	ctx := common.WithEnforcementDatabaseBinding(t.Context())
	pg := common.PostgresConfig{DSN: policyProcessDSN(f, f.reader)}
	cfg := &common.Config{PolicyEnforcementEnabled: true, Postgres: pg}
	control, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, "alpha", common.CURRENT_DATABASE_VERSION)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close()) })
	reader, err := common.OpenProtectedReadPool(ctx, pg, policyProcessDSN(f, f.protected), "alpha", "alpha")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	writer, err := common.OpenProtectedWritePool(ctx, pg, policyProcessDSN(f, f.old), "alpha", "alpha")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	for _, pool := range []*sql.DB{control, reader, writer} {
		pool.SetMaxIdleConns(0)
		require.NoError(t, pool.PingContext(ctx))
		require.NoError(t, pool.PingContext(ctx))
	}
}
