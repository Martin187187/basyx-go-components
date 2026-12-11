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
	"encoding/json"
	"slices"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type managementDatabasePools struct {
	manager []string
	policy  []string
}

func TestProtectedManagementPoolsRequireTheControllerDatabase(t *testing.T) {
	t.Parallel()
	first, second := newFixture(t), newFixture(t)
	issuer, _ := recorderTestIdentity(t)
	admin := issuer + "|manager"
	firstPools := configureManagementDatabasePools(t, first, admin)
	secondPools := configureManagementDatabasePools(t, second, admin)
	raw, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	base := []string{"RLS_PV_ENABLED=true", "ABAC_ENABLED=true", "REBAC_ENABLED=true", "REBAC_ADMINISTRATORS=" + admin,
		"ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never", "ABAC_MANAGEMENT_API_ENABLED=true", "BASYX_HISTORY_MODE=off",
		"POSTGRES_READER_DSN=", "GENERAL_AASREGISTRYINTEGRATION=false", "GENERAL_SUBMODELREGISTRYINTEGRATION=false",
		"OIDC_TRUSTLISTPATH=" + privateFile(t, t.TempDir(), "trust.json", raw), "POSTGRES_DSN=" + policyProcessDSN(first, first.reader)}
	bin := processBinary(t, "submodelrepositoryservice")
	for _, c := range []struct {
		name            string
		manager, policy []string
	}{
		{"manager", secondPools.manager, firstPools.policy},
		{"policy administrator", firstPools.manager, secondPools.policy},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := slices.Concat(base, c.manager, c.policy)
			assertRepositoryDatabaseStartupError(t, bin, env, "DB-ENFORCEMENT-IDENTITY-MISMATCH")
		})
	}
	startPolicyService(t, bin, slices.Concat(base, firstPools.manager, firstPools.policy))
}

func configureManagementDatabasePools(t *testing.T, f *scopeFixture, admin string) managementDatabasePools {
	t.Helper()
	keys := f.installReadKeys(t, f.protected, f.old)
	for _, name := range []string{"restrict_policy_follower", "isolated_admin_publisher"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	scopes := f.split()
	scopes[0].Controllers, scopes[0].Readers = []string{f.reader}, nil
	scopes[0].Managers, scopes[0].PolicyAdmins = []string{f.protected}, []string{f.old}
	scopes[0].ReBACAdministrators = []string{admin}
	scopes[0].StartupPublisher = f.alpha
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(draftAdministrationPolicy), "management-pool-fixture")
	require.NoError(t, err)
	dir := t.TempDir()
	return managementDatabasePools{
		manager: []string{"RLS_PV_MANAGER_DSN=" + policyProcessDSN(f, f.protected),
			"RLS_PV_MANAGER_BINDING_KEY_FILE=" + privateFile(t, dir, "manager.key", []byte(keys[f.protected]))},
		policy: []string{"RLS_PV_POLICY_ADMIN_DSN=" + policyProcessDSN(f, f.old),
			"RLS_PV_POLICY_ADMIN_BINDING_KEY_FILE=" + privateFile(t, dir, "policy.key", []byte(keys[f.old]))},
	}
}
