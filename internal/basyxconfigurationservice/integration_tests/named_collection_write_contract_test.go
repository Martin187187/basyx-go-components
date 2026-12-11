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

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const namedCollectionStart = `{"modelType":"SubmodelElementCollection","idShort":"Bundle","category":"INITIAL","value":[
{"modelType":"Property","idShort":"Reading","category":"INITIAL","valueType":"xs:string","value":"before"},
{"modelType":"SubmodelElementCollection","idShort":"Inner","value":[{"modelType":"Property","idShort":"Inside","valueType":"xs:string","value":"initial"}]}]}`

const namedCollectionChanged = `{"modelType":"SubmodelElementCollection","value":[
{"modelType":"SubmodelElementCollection","idShort":"Inner","value":[{"modelType":"Property","idShort":"Inside","valueType":"xs:string","value":"changed"}]},
{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"after"}]}`

func namedCollectionWriteRules() []any {
	rules := namedPropertyWriteRules()
	for _, route := range []string{"/submodels/*/submodel-elements/*", "/shells/*/submodels/*/submodel-elements/*"} {
		for _, spec := range []struct{ actor, value string }{
			{"oldStateOnly", "before"}, {"newStateOnly", "after"}, {"moving", "before"}, {"moving", "after"},
		} {
			rule := elementReadTestRule(spec.actor, route)
			rule["ACL"].(map[string]any)["RIGHTS"] = []string{"UPDATE"}
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sme.Bundle.Reading#value", spec.value)}}
			rules = append(rules, rule)
		}
	}
	return rules
}

func TestProtectedNamedCollectionWrites(t *testing.T) {
	for _, standalone := range []string{"submodelrepositoryservice", "aasrepositoryservice"} {
		t.Run(standalone, func(t *testing.T) {
			f, home, issuer, process, environment, _ := directCreateProcesses(t, standalone, namedCollectionWriteRules())
			linked := standalone == "aasrepositoryservice"
			for _, mount := range []struct {
				name string
				api  environmentReadClient
			}{{standalone, process}, {"environment", environment}} {
				t.Run(mount.name, func(t *testing.T) {
					id, shell := seedNamedCollectionWrite(t, f, mount.name)
					root := "/submodels/" + common.EncodeString(id)
					if linked {
						root = linkedFullPath(shell, id)
					}
					contract := namedCollectionWriteContract{namedPropertyWriteContract{propertyMetadataContract{
						fixture: f, api: mount.api, model: id, address: root + "/submodel-elements/",
					}}}
					contract.verifyCollectionReplacement(t)
					contract.verifyCollectionScope(t, home, issuer, shell)
				})
			}
		})
	}
}

func seedNamedCollectionWrite(t *testing.T, f *scopeFixture, mount string) (string, string) {
	t.Helper()
	id, shell := "urn:fixture:collection-write:"+mount, "urn:fixture:collection-write:shell:"+mount
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(namedCollectionStart), &raw))
	collection, err := jsonization.SubmodelElementFromJsonable(raw)
	require.NoError(t, err)
	sm := types.NewSubmodel(id)
	sm.SetSubmodelElements([]types.ISubmodelElement{collection})
	storeMetadataFixture(t, f, sm)
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)})
	seedAppendShell(t, f, shell, "NamedCollectionShell", []types.IReference{ref})
	return id, shell
}

type namedCollectionWriteContract struct{ namedPropertyWriteContract }

type namedCollectionPoint struct {
	row, revision, position int64
	category                sql.NullString
}

func (c namedCollectionWriteContract) point(t *testing.T, path string) namedCollectionPoint {
	t.Helper()
	q := dialect.From(goqu.T("submodel_element").As("e")).Select(goqu.I("e.id"), goqu.I("r.revision"), goqu.I("e.position"), goqu.I("e.category")).
		Join(goqu.T("submodel").As("s"), goqu.On(goqu.I("e.submodel_id").Eq(goqu.I("s.id")))).
		Join(goqu.T("resource_revision").As("r"), goqu.On(goqu.I("r.identifier").Eq(goqu.I("s.submodel_identifier")), goqu.I("r.kind").Eq("submodel"))).
		Where(goqu.I("s.submodel_identifier").Eq(c.model), goqu.I("e.idshort_path").Eq(path))
	var row namedCollectionPoint
	require.NoError(t, readRow(t, c.fixture.db, q, &row.row, &row.revision, &row.position, &row.category))
	return row
}

func (c namedCollectionWriteContract) verifyCollectionReplacement(t *testing.T) {
	t.Helper()
	const member, inner, nested = "Bundle", "Bundle.Inner", "Bundle.Inner.Inside"
	before, beforeInner, beforeNested := c.point(t, member), c.point(t, inner), c.stored(t, nested)
	for _, denial := range []struct {
		actor, method, tag string
		status             int
	}{
		{"newStateOnly", http.MethodPatch, "", 404}, {"oldStateOnly", http.MethodPatch, `"stale"`, 500},
		{"newStateOnly", http.MethodPut, "", 403}, {"oldStateOnly", http.MethodPut, `"stale"`, 403},
		{"writer", http.MethodPatch, `"stale"`, 412},
	} {
		got := c.send(t, denial.actor, denial.method, member, namedCollectionChanged, denial.tag, "")
		require.Equal(t, denial.status, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, before, c.point(t, member))
		require.Equal(t, beforeNested, c.stored(t, nested))
	}
	got := c.send(t, "moving", http.MethodPut, member, namedCollectionChanged, "*", "")
	require.Equal(t, 204, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
	after, innerAfter, nestedAfter := c.point(t, member), c.point(t, inner), c.stored(t, nested)
	require.Equal(t, before.row, after.row)
	require.Equal(t, before.position, after.position)
	require.False(t, after.category.Valid)
	require.Equal(t, beforeInner.row, innerAfter.row)
	require.Equal(t, int64(0), innerAfter.position)
	require.Equal(t, beforeNested.row, nestedAfter.row)
	require.Equal(t, "changed", nestedAfter.text.String)
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		got = c.send(t, "writer", method, member, `{"modelType":"SubmodelElementCollection","value":[]}`, "", "")
		require.Equal(t, 503, got.Status, string(got.Body))
		require.Equal(t, after, c.point(t, member))
		require.Equal(t, nestedAfter, c.stored(t, nested))
	}
}

func (c namedCollectionWriteContract) verifyCollectionScope(t *testing.T, home *sql.DB, issuer, shell string) {
	t.Helper()
	const member, leaf = "Bundle", "Bundle.Reading"
	source := linkedResourceGrant(t, c.fixture, rebac.TypeSubmodel, c.model, issuer, "editor")
	storeDeleteElementGrant(t, home, source, member, "editor", rebac.RelationEditor)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "editor")))
	other := c.fixture.service(t, c.fixture.beta, "beta")
	storeDeleteElementGrant(t, other, source, member, "foreignEditor", rebac.RelationEditor)
	require.True(t, insertGrant(t, other, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "foreignEditor")))
	const body = `{"modelType":"SubmodelElementCollection","idShort":"Ignored","category":"EDITED"}`
	tag := elementDeleteTag(t, c.api, c.address+member)
	before := c.point(t, member)
	beforeLeaf := c.stored(t, leaf)
	denied := c.send(t, "foreignEditor", http.MethodPatch, member, body, tag, "")
	require.Equal(t, 403, denied.Status, string(denied.Body))
	require.Equal(t, before, c.point(t, member))
	out := make(chan testenv.HTTPResult, 2)
	for range 2 {
		go func() { out <- c.send(t, "editor", http.MethodPatch, member, body, tag, "") }()
	}
	first, second := <-out, <-out
	require.ElementsMatch(t, []int{204, 412}, []int{first.Status, second.Status})
	after, updatedLeaf := c.point(t, member), c.stored(t, leaf)
	require.Equal(t, before.row, after.row)
	require.Equal(t, "EDITED", after.category.String)
	require.Equal(t, after.revision, updatedLeaf.revision)
	beforeLeaf.revision = updatedLeaf.revision
	require.Equal(t, beforeLeaf, updatedLeaf)
}
