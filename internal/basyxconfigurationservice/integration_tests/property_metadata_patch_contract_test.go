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
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func propertyMetadataRules() []any {
	rules := []any{elementReadTestRule("observe", "/shells/*"), elementReadTestRule("writer", "/shells/*")}
	for _, actor := range []string{"oldStateOnly", "newStateOnly", "moving"} {
		rules = append(rules, elementReadTestRule(actor, "/shells/*"))
	}
	for _, base := range []string{"/submodels/*/submodel-elements/*", "/shells/*/submodels/*/submodel-elements/*"} {
		route := base + "/$metadata"
		rules = append(rules, elementReadTestRule("observe", route))
		for _, spec := range []struct{ actor, value string }{
			{"writer", ""}, {"noShell", ""}, {"oldStateOnly", "1"}, {"newStateOnly", "true"}, {"moving", "1"}, {"moving", "true"},
		} {
			rule := elementReadTestRule(spec.actor, route)
			rule["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
			if spec.value != "" {
				rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sme.Flip#value", spec.value)}}
			}
			rules = append(rules, rule)
		}
	}
	return rules
}

func TestProtectedPropertyMetadataPatch(t *testing.T) {
	t.Run("direct-submodel-repository", func(t *testing.T) {
		f, home, issuer, standalone, _, _ := directCreateProcesses(t, "submodelrepositoryservice", propertyMetadataRules())
		checkPropertyMetadataMount(t, f, home, issuer, standalone, "submodel", false)
	})
	t.Run("shell-and-environment", func(t *testing.T) {
		f, home, issuer, standalone, environment, _ := directCreateProcesses(t, "aasrepositoryservice", propertyMetadataRules())
		for _, mount := range []struct {
			name   string
			api    environmentReadClient
			linked bool
		}{{"shell", standalone, true}, {"environment-direct", environment, false}, {"environment-linked", environment, true}} {
			t.Run(mount.name, func(t *testing.T) {
				checkPropertyMetadataMount(t, f, home, issuer, mount.api, mount.name, mount.linked)
			})
		}
	})
}

func checkPropertyMetadataMount(t *testing.T, f *scopeFixture, home *sql.DB, issuer string, api environmentReadClient, mount string, linked bool) {
	t.Helper()
	id, shell := seedPropertyMetadataPatch(t, f, mount)
	root := "/submodels/" + common.EncodeString(id)
	if linked {
		root = linkedFullPath(shell, id)
	}
	tests := propertyMetadataContract{fixture: f, api: api, model: id, address: root + "/submodel-elements/"}
	tests.verifyAuthorizationAndTypes(t, linked)
	tests.verifyCategoryPatch(t, home, issuer, shell)
}

func seedPropertyMetadataPatch(t *testing.T, f *scopeFixture, mount string) (string, string) {
	t.Helper()
	id, shell := "urn:fixture:protected-property-metadata:"+mount, "urn:fixture:protected-property-metadata:shell:"+mount
	sm := types.NewSubmodel(id)
	property := func(id, value string, datatype types.DataTypeDefXSD) types.IProperty {
		p := types.NewProperty(datatype)
		category := "INITIAL"
		p.SetIDShort(&id)
		p.SetCategory(&category)
		p.SetValue(&value)
		return p
	}
	groupName := "Bundle"
	group := types.NewSubmodelElementCollection()
	group.SetIDShort(&groupName)
	group.SetValue([]types.ISubmodelElement{property("Reading", "calibration", types.DataTypeDefXSDString)})
	sm.SetSubmodelElements([]types.ISubmodelElement{
		property("Flip", "1", types.DataTypeDefXSDString), property("Bad", "invalid-bool", types.DataTypeDefXSDString),
		property("Flag", "false", types.DataTypeDefXSDBoolean), group,
	})
	storeMetadataFixture(t, f, sm)
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)})
	seedAppendShell(t, f, shell, "MetadataShell", []types.IReference{ref})
	return id, shell
}

type propertyMetadataContract struct {
	fixture        *scopeFixture
	api            environmentReadClient
	model, address string
}

type storedMetadataProperty struct {
	row, revision  int64
	category, text sql.NullString
	boolean        sql.NullBool
	datatype       int
}

func (c propertyMetadataContract) stored(t *testing.T, path string) storedMetadataProperty {
	t.Helper()
	q := dialect.From(goqu.T("submodel_element").As("e")).Select(goqu.I("e.id"), goqu.I("r.revision"), goqu.I("e.category"),
		goqu.I("p.value_text"), goqu.I("p.value_bool"), goqu.I("p.value_type")).
		Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("e.submodel_id").Eq(goqu.I("s.id")))).
		Join(goqu.T("property_element").As("p"), goqu.On(goqu.I("p.id").Eq(goqu.I("e.id")))).
		Join(goqu.T("resource_revision").As("r"), goqu.On(goqu.I("r.identifier").Eq(goqu.I("s.submodel_identifier")), goqu.I("r.kind").Eq("submodel"))).
		Where(goqu.I("s.submodel_identifier").Eq(c.model), goqu.I("e.idshort_path").Eq(path))
	var value storedMetadataProperty
	require.NoError(t, readRow(t, c.fixture.db, q, &value.row, &value.revision, &value.category, &value.text, &value.boolean, &value.datatype))
	return value
}

func (c propertyMetadataContract) patch(t *testing.T, actor, path, body, tag string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + c.api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if tag != "" {
		headers["If-Match"] = tag
	}
	return testenv.DoHTTP(t, http.MethodPatch, c.addressURL(path), []byte(body), headers)
}

func (c propertyMetadataContract) addressURL(path string) string {
	return c.api.base + c.address + path + "/$metadata"
}

func (c propertyMetadataContract) tag(t *testing.T, path string) string {
	t.Helper()
	return elementDeleteTag(t, c.api, c.address+path+"/$metadata")
}

func (c propertyMetadataContract) verifyAuthorizationAndTypes(t *testing.T, linked bool) {
	t.Helper()
	const change = `{"modelType":"Property","valueType":"xs:boolean"}`
	before := c.stored(t, "Flip")
	for _, test := range []struct {
		actor, path, tag string
		status           int
	}{
		{"newStateOnly", "Flip", "", http.StatusForbidden},
		{"oldStateOnly", "Flip", `"stale"`, http.StatusForbidden},
		{"writer", "Flip", `"stale"`, http.StatusPreconditionFailed},
		{"writer", "Bad", `"stale"`, http.StatusBadRequest},
		{"writer", "Missing", "", http.StatusNotFound},
	} {
		got := c.patch(t, test.actor, test.path, change, test.tag)
		require.Equal(t, test.status, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, before, c.stored(t, "Flip"))
	}
	if linked {
		got := c.patch(t, "noShell", "Flip", change, "")
		require.Equal(t, http.StatusForbidden, got.Status, string(got.Body))
	}
	got := c.patch(t, "moving", "Flip", change, c.tag(t, "Flip"))
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	require.Empty(t, got.Body)
	require.NotEmpty(t, got.Header.Get("ETag"))
	after := c.stored(t, "Flip")
	require.Equal(t, before.row, after.row)
	require.Less(t, before.revision, after.revision)
	require.Equal(t, 2, after.datatype)
	require.False(t, after.text.Valid)
	require.Equal(t, sql.NullBool{Bool: true, Valid: true}, after.boolean)

	got = c.patch(t, "writer", "Flag", `{"modelType":"Property","valueType":"xs:string"}`, c.tag(t, "Flag"))
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	flag := c.stored(t, "Flag")
	require.False(t, flag.boolean.Valid)
	require.Equal(t, sql.NullString{String: "false", Valid: true}, flag.text)
	require.Equal(t, 24, flag.datatype)
}

func (c propertyMetadataContract) verifyCategoryPatch(t *testing.T, home *sql.DB, issuer, shell string) {
	t.Helper()
	const member = "Bundle.Reading"
	before := c.stored(t, member)
	grant := linkedResourceGrant(t, c.fixture, rebac.TypeSubmodel, c.model, issuer, "ancestor")
	ancestor := storeDeleteElementGrant(t, home, grant, "Bundle", "ancestor", rebac.RelationEditor)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "ancestor")))
	current := c.tag(t, member)
	c.verifyRevocation(t, home, grant, shell, issuer, member, current)
	changed := c.patch(t, "ancestor", member, `{"modelType":"Property","category":null,"idShort":"Ignored"}`, current)
	require.Equal(t, http.StatusNoContent, changed.Status, string(changed.Body))
	require.NotEmpty(t, changed.Header.Get("ETag"))
	cleared := c.stored(t, member)
	require.False(t, cleared.category.Valid)
	require.Equal(t, before.row, cleared.row)
	require.Equal(t, before.text, cleared.text)
	require.Less(t, before.revision, cleared.revision)
	res := c.api.request(t, "observe", http.MethodGet, c.address+member+"/$metadata", nil, "")
	var projected map[string]any
	require.NoError(t, json.Unmarshal(res.Body, &projected))
	require.Equal(t, "Reading", projected["idShort"])
	omitted := c.patch(t, "ancestor", member, `{"modelType":"Property"}`, res.Header.Get("ETag"))
	require.Equal(t, http.StatusNoContent, omitted.Status, string(omitted.Body))
	require.Less(t, cleared.revision, c.stored(t, member).revision)
	require.Len(t, mustGrants(t, home, ancestor.ObjectKey), 1)
}

func (c propertyMetadataContract) verifyRevocation(t *testing.T, home *sql.DB, source rebac.Grant, shell, issuer, member, tag string) {
	t.Helper()
	revoked := storeDeleteElementGrant(t, home, source, "Bundle", "revokedMetadata", rebac.RelationEditor)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "revokedMetadata")))
	before := c.stored(t, member)
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, revoked))
	done := make(chan testenv.HTTPResult, 1)
	go func() {
		done <- c.patch(t, "revokedMetadata", member, `{"modelType":"Property","category":"DENIED"}`, tag)
	}()
	waitForDPPDatabaseLock(t, c.fixture, c.fixture.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	require.Equal(t, before, c.stored(t, member))
}
