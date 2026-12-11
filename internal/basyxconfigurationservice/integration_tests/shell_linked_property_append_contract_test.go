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
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const linkedAppendRoute = "/shells/*/submodels/*/submodel-elements"

func linkedPropertyAppendRules() []any {
	rules := []any{elementReadTestRule("writer", "/shells/*")}
	for _, actor := range []string{"writer", "noShellRead"} {
		for _, route := range []string{linkedAppendRoute, linkedAppendRoute + "/*"} {
			grant := elementReadTestRule(actor, route)
			grant["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
			rules = append(rules, grant)
		}
	}
	return rules
}

func TestProtectedLinkedPropertyAppend(t *testing.T) {
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "aasrepositoryservice", linkedPropertyAppendRules())
	other := f.service(t, f.beta, "beta")
	for _, service := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(service.name, func(t *testing.T) {
			target, shell, supplying := seedLinkedPropertyAppend(t, f, service.name)
			path := linkedFullPath(shell, target) + "/submodel-elements"
			verifyLinkedPropertyAppendHTTP(t, service.api, path)
			verifyLinkedPropertyAppendRelationship(t, f, home, other, issuer, service.api, path, target, shell, supplying)
			verifyLinkedPropertyAppendRows(t, f, target)
		})
	}
}

func seedLinkedPropertyAppend(t *testing.T, f *scopeFixture, mount string) (target, shell, supplying string) {
	t.Helper()
	target = "urn:fixture:linked-property-append:target:" + mount
	shell = "urn:fixture:linked-property-append:shell:" + mount
	supplying = "urn:fixture:linked-property-append:supplying:" + mount
	submodel := types.NewSubmodel(target)
	group := types.NewSubmodelElementCollection()
	groupName, beforeName, stored := "Group", "Before", "unchanged"
	group.SetIDShort(&groupName)
	before := types.NewProperty(types.DataTypeDefXSDString)
	before.SetIDShort(&beforeName)
	before.SetValue(&stored)
	group.SetValue([]types.ISubmodelElement{before})
	submodel.SetSubmodelElements([]types.ISubmodelElement{group})
	storeMetadataFixture(t, f, submodel)
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, target)})
	seedAppendShell(t, f, shell, "AddressedShell", []types.IReference{ref})
	seedAppendShell(t, f, supplying, "SupplyingShell", []types.IReference{ref})
	return target, shell, supplying
}

func verifyLinkedPropertyAppendHTTP(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	for _, check := range []struct {
		actor, suffix, name, match string
		want                       int
	}{
		{"writer", "", "Root", "", http.StatusCreated},
		{"writer", "/Group", "Nested", "", http.StatusCreated},
		{"writer", "/Group", "Nested", "", http.StatusConflict},
		{"writer", "/Missing", "NeverWritten", "", http.StatusNotFound},
		{"writer", "/Group.Before", "NeverWritten", "", http.StatusBadRequest},
		{"noShellRead", "", "NeverWritten", "", http.StatusForbidden},
		{"writer", "", "NeverWritten", `"old"`, http.StatusPreconditionFailed},
	} {
		result := linkedPropertyAppendRequest(t, api, check.actor, path+check.suffix, check.name, check.match)
		require.Equal(t, check.want, result.Status, string(result.Body))
		if check.want == http.StatusCreated {
			require.JSONEq(t, linkedPropertyAppendBody(check.name), string(result.Body))
			require.NotEmpty(t, result.Header.Get("ETag"))
			location := path + "/" + check.name
			if check.suffix != "" {
				location = path + check.suffix + "." + check.name
			}
			require.Equal(t, api.base+location, result.Header.Get("Location"))
		} else {
			require.Empty(t, result.Header.Get("ETag"))
		}
	}
}

func verifyLinkedPropertyAppendRelationship(t *testing.T, f *scopeFixture, home, other *sql.DB, issuer string,
	api environmentReadClient, path, target, shell, supplying string,
) {
	t.Helper()
	directTarget := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "directWriter")
	directTarget.Relation = "editor"
	require.True(t, insertGrant(t, home, directTarget))
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "directWriter")))
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "inheritedWriter")))
	supplier := linkedResourceGrant(t, f, rebac.TypeAAS, supplying, issuer, "inheritedWriter")
	supplier.Relation = "editor"
	require.True(t, insertGrant(t, home, supplier))
	shellFixtureApproval(t, home, directTarget.ObjectUUID, supplier.ObjectUUID, true)
	foreign := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "foreignWriter")
	foreign.Relation = "editor"
	require.True(t, insertGrant(t, other, foreign))
	require.True(t, insertGrant(t, other, linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "foreignWriter")))

	for _, check := range []struct {
		actor, suffix, name string
		want                int
	}{
		{"directWriter", "", "Direct", http.StatusCreated},
		{"inheritedWriter", "/Group", "Inherited", http.StatusCreated},
		{"foreignWriter", "", "NeverWritten", http.StatusForbidden},
	} {
		got := linkedPropertyAppendRequest(t, api, check.actor, path+check.suffix, check.name, "")
		require.Equal(t, check.want, got.Status, string(got.Body))
	}
	verifyLinkedPropertyAppendRevocation(t, f, home, api, path, directTarget.ObjectUUID, supplier.ObjectUUID)
	revoked := linkedPropertyAppendRequest(t, api, "inheritedWriter", path+"/Group", "NeverWritten", "")
	require.Equal(t, http.StatusForbidden, revoked.Status, string(revoked.Body))
}

func verifyLinkedPropertyAppendRevocation(t *testing.T, f *scopeFixture, home *sql.DB, api environmentReadClient,
	path, target, supplier string,
) {
	t.Helper()
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	removed, err := rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(supplier, target))
	require.NoError(t, err)
	require.Len(t, removed, 1)
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- linkedPropertyAppendRequest(t, api, "inheritedWriter", path, "NeverWritten", "") }()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
}

func linkedPropertyAppendBody(name string) string {
	return `{"modelType":"Property","idShort":"` + name + `","valueType":"xs:string","value":"committed"}`
}

func linkedPropertyAppendRequest(t *testing.T, api environmentReadClient, actor, path, name, match string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	return testenv.DoHTTP(t, http.MethodPost, api.base+path, []byte(linkedPropertyAppendBody(name)), headers)
}

func verifyLinkedPropertyAppendRows(t *testing.T, f *scopeFixture, target string) {
	t.Helper()
	q := dialect.From(goqu.T("submodel_element").As("e")).Join(goqu.T("submodel").As("s"),
		goqu.On(goqu.I("s.id").Eq(goqu.I("e.submodel_id")))).
		Select(goqu.Func("jsonb_object_agg", goqu.I("e.idshort_path"), goqu.I("e.position"))).
		Where(goqu.I("s.submodel_identifier").Eq(target))
	var cells []byte
	require.NoError(t, readRow(t, f.db, q, &cells))
	var positions map[string]int
	require.NoError(t, json.Unmarshal(cells, &positions))
	require.Equal(t, map[string]int{"Group": 0, "Group.Before": 0, "Group.Nested": 1, "Group.Inherited": 2, "Root": 1, "Direct": 2}, positions)
}
