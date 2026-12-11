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
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestCompanyLookupCapabilityIsolatesSharedDescriptorStorage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	storeShellDescriptorPoint(t, f)
	before, err := readShellDescriptorFixture(t.Context(), t, f)
	require.NoError(t, err)
	revision, hasRevision := testenv.ResourceRevision(t, f.db, "aasDescriptor", shellPointID)
	require.True(t, hasRevision)
	companyScopes := f.split()
	companyScopes[0].CompanyLogins = []string{f.protected}
	require.NoError(t, f.migrate(t, companyScopes...))
	verifyCompanyStorageGrants(t, f)

	base := startPolicyService(t, processBinary(t, "companylookupservice"), []string{
		"POSTGRES_DSN=" + policyProcessDSN(f, f.protected), "RLS_PV_ENABLED=true", "ABAC_POLICY_SCOPE=alpha",
		"ABAC_ENABLED=true", "REBAC_ENABLED=true", "SERVER_VERIFICATIONENDPOINTAVAILABLE=true",
	})
	publicCompanyLifecycle(t, base)
	verifyPublicCompanyPackageStaging(t, f, base)
	got, err := readShellDescriptorFixture(t.Context(), t, f)
	require.NoError(t, err)
	expectedDocument, err := json.Marshal(before)
	require.NoError(t, err)
	storedDocument, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, string(expectedDocument), string(storedDocument))
	gotRevision, exists := testenv.ResourceRevision(t, f.db, "aasDescriptor", shellPointID)
	require.True(t, exists)
	require.Equal(t, revision, gotRevision)
}

func verifyCompanyStorageGrants(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, table := range []string{"descriptor", "descriptor_payload", "aas_descriptor", "submodel_descriptor", "aas_descriptor_endpoint",
		"specific_asset_id", "company_descriptor", "company_descriptor_name_option", "company_descriptor_asset_id_regex", "resource_revision"} {
		const tablePrivileges = "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER"
		var tableAccess, columnAccess bool
		require.NoError(t, readRow(t, f.db, dialect.Select(
			goqu.Func("has_table_privilege", f.protected, "public."+table, tablePrivileges),
			goqu.Func("has_any_column_privilege", f.protected, "public."+table, "SELECT,INSERT,UPDATE,REFERENCES"),
		), &tableAccess, &columnAccess))
		require.False(t, tableAccess || columnAccess, table)
	}
	var sequenceAccess, companyFunction, registryFunction bool
	require.NoError(t, readRow(t, f.db, dialect.Select(
		goqu.Func("has_sequence_privilege", f.protected, "public.descriptor_id_seq", "SELECT,USAGE,UPDATE"),
		goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.company_lookup_read(text)", "EXECUTE"),
		goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.read_shell_descriptor()", "EXECUTE"),
	), &sequenceAccess, &companyFunction, &registryFunction))
	require.False(t, sequenceAccess || registryFunction)
	require.True(t, companyFunction)
	cfg := &common.Config{PolicyEnforcementEnabled: true, Postgres: common.PostgresConfig{DSN: policyProcessDSN(f, f.alpha)}}
	cfg.ABAC.PolicyScope = "alpha"
	_, err := common.OpenCompanyLookupPools(t.Context(), cfg)
	require.ErrorContains(t, err, "DB-ENFORCEMENT-PAYLOADACL")
}

func verifyPublicCompanyPackageStaging(t *testing.T, f *scopeFixture, base string) {
	t.Helper()
	before := rowCount(t, f.db, "pg_catalog.pg_largeobject_metadata")
	archive, err := os.ReadFile(filepath.Join("..", "..", "aasenvironment", "integration_tests", "testdata", "ProductionPlanSFKL.aasx")) // #nosec G304 -- static repository fixture.
	require.NoError(t, err)
	for _, test := range []struct {
		mime   string
		format string
		body   []byte
	}{
		{"application/json", "json", []byte(`{"modelType":"Submodel","id":"urn:company:verification"}`)},
		{"application/xml", "xml", []byte(`<environment xmlns="https://admin-shell.io/aas/3/2"><assetAdministrationShells /><submodels /><conceptDescriptions /></environment>`)},
		{"application/aasx+xml", "aasx", archive},
	} {
		res := testenv.DoHTTP(t, http.MethodPost, base+"/verify", test.body, map[string]string{"Content-Type": test.mime})
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
		var result map[string]any
		require.NoError(t, json.Unmarshal(res.Body, &result))
		require.Equal(t, test.format, result["format"])
	}
	require.Equal(t, before, rowCount(t, f.db, "pg_catalog.pg_largeobject_metadata"))
}

func TestCompanyLookupCutoverRejectsAmbiguousDescriptorOwners(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	storeShellDescriptorPoint(t, f)
	var owner int64
	require.NoError(t, readRow(t, f.db, dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(shellPointID)), &owner))
	query, args, err := dialect.Insert("company_descriptor").Rows(goqu.Record{
		"descriptor_id": owner, "company_domain": "conflicting.example.com", "company_name": "Historical import",
	}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	scopes := f.split()
	scopes[0].CompanyLogins = []string{f.protected}
	require.ErrorContains(t, f.migrate(t, scopes...), "ENFORCEMENT-COMPANY-OWNER")
}
