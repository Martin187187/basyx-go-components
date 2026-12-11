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
	"net/http"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func namedPropertyWriteRules() []any {
	rules := []any{}
	for _, actor := range []string{"observe", "writer", "creator", "oldStateOnly", "newStateOnly", "moving"} {
		rules = append(rules, elementReadTestRule(actor, "/shells/*"))
	}
	for _, route := range []string{"/submodels/*/submodel-elements/*", "/shells/*/submodels/*/submodel-elements/*"} {
		rules = append(rules, elementReadTestRule("observe", route))
		create := elementReadTestRule("creator", route)
		create["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
		rules = append(rules, create)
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

func TestProtectedNamedPropertyWrites(t *testing.T) {
	for _, standalone := range []string{"submodelrepositoryservice", "aasrepositoryservice"} {
		t.Run(standalone, func(t *testing.T) {
			f, home, issuer, process, environment, _ := directCreateProcesses(t, standalone, namedPropertyWriteRules())
			linked := standalone == "aasrepositoryservice"
			for _, mount := range []struct {
				name string
				api  environmentReadClient
			}{{standalone, process}, {"environment", environment}} {
				t.Run(mount.name, func(t *testing.T) {
					id, shell := seedPropertyMetadataPatch(t, f, mount.name)
					root := "/submodels/" + common.EncodeString(id)
					if linked {
						root = linkedFullPath(shell, id)
					}
					contract := namedPropertyWriteContract{propertyMetadataContract{fixture: f, api: mount.api, model: id, address: root + "/submodel-elements/"}}
					contract.verifyStates(t, linked)
					contract.verifyCreation(t)
					contract.verifyScope(t, home, issuer, shell)
				})
			}
		})
	}
}

type namedPropertyWriteContract struct{ propertyMetadataContract }

const namedPropertyWriteValue = `{"modelType":"Property","valueType":"xs:string","value":"created"}`

func (c namedPropertyWriteContract) send(t *testing.T, actor, method, path, body, match, noneMatch string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + c.api.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	if noneMatch != "" {
		headers["If-None-Match"] = noneMatch
	}
	return testenv.DoHTTP(t, method, c.api.base+c.address+path, []byte(body), headers)
}

func (c namedPropertyWriteContract) verifyStates(t *testing.T, linked bool) {
	t.Helper()
	const typed = `{"modelType":"Property","valueType":"xs:boolean","value":"true"}`
	before := c.stored(t, "Flip")
	denials := []struct {
		actor, method, path, tag string
		status                   int
	}{
		{"newStateOnly", http.MethodPatch, "Flip", "", 404},
		{"oldStateOnly", http.MethodPatch, "Flip", `"stale"`, 500},
		{"newStateOnly", http.MethodPut, "Flip", "", 403},
		{"oldStateOnly", http.MethodPut, "Flip", `"stale"`, 403},
		{"writer", http.MethodPatch, "Flip", `"stale"`, 412},
		{"writer", http.MethodPut, "Flip", `"stale"`, 412},
		{"writer", http.MethodPatch, "Missing", "", 404},
		{"creator", http.MethodPut, "Flip", "", 403},
	}
	if linked {
		denials = append(denials, struct {
			actor, method, path, tag string
			status                   int
		}{"noShell", http.MethodPatch, "Flip", "", 403})
	}
	for _, check := range denials {
		got := c.send(t, check.actor, check.method, check.path, typed, check.tag, "")
		require.Equal(t, check.status, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		require.Equal(t, before, c.stored(t, "Flip"))
	}
	got := c.send(t, "moving", http.MethodPut, "Flip", typed, "*", "")
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	require.Empty(t, got.Header.Get("ETag"))
	after := c.stored(t, "Flip")
	require.Equal(t, before.row, after.row)
	require.False(t, after.text.Valid)
	require.False(t, after.category.Valid)
	require.Equal(t, sql.NullBool{Bool: true, Valid: true}, after.boolean)

	const patched = `{"modelType":"Property","valueType":"xs:boolean","category":"PATCHED","idShort":"Ignored"}`
	tag := elementDeleteTag(t, c.api, c.address+"Flip")
	got = c.send(t, "writer", http.MethodPatch, "Flip", patched, tag, "")
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	require.NotEmpty(t, got.Header.Get("ETag"))
	merged := c.stored(t, "Flip")
	require.Equal(t, after.row, merged.row)
	require.Equal(t, after.boolean, merged.boolean)
	require.Equal(t, sql.NullString{String: "PATCHED", Valid: true}, merged.category)
	require.Less(t, after.revision, merged.revision)
}

func (c namedPropertyWriteContract) verifyCreation(t *testing.T) {
	t.Helper()
	for _, entry := range []struct {
		path, match, noneMatch string
		status                 int
	}{
		{"RootNew", "*", "", 412},
		{"RootNew", "", "*", 201},
		{"Bundle.LeafNew", elementDeleteTag(t, c.api, c.address+"Flip"), "", 412},
		{"Bundle.LeafNew", "", "*", 201},
		{"Missing.New", "", "", 404},
		{"Flip.New", "", "", 400},
	} {
		got := c.send(t, "creator", http.MethodPut, entry.path, namedPropertyWriteValue, entry.match, entry.noneMatch)
		require.Equal(t, entry.status, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
		if entry.status == http.StatusCreated {
			require.Equal(t, c.api.base+c.address+entry.path, got.Header.Get("Location"))
			require.Equal(t, sql.NullString{String: "created", Valid: true}, c.stored(t, entry.path).text)
		}
	}
}

func (c namedPropertyWriteContract) verifyScope(t *testing.T, home *sql.DB, issuer, shell string) {
	t.Helper()
	const member = "Bundle.Reading"
	source := linkedResourceGrant(t, c.fixture, rebac.TypeSubmodel, c.model, issuer, "ancestor")
	storeDeleteElementGrant(t, home, source, "Bundle", "ancestor", rebac.RelationEditor)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "ancestor")))
	other := c.fixture.service(t, c.fixture.beta, "beta")
	storeDeleteElementGrant(t, other, source, "Bundle", "foreign", rebac.RelationEditor)
	require.True(t, insertGrant(t, other, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, "foreign")))

	const changed = `{"modelType":"Property","valueType":"xs:string","value":"shared"}`
	before := c.stored(t, member)
	denied := c.send(t, "foreign", http.MethodPatch, member, changed, "", "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Equal(t, before, c.stored(t, member))
	got := c.send(t, "ancestor", http.MethodPatch, member, changed, "", "")
	require.Equal(t, http.StatusNoContent, got.Status, string(got.Body))
	require.Equal(t, before.row, c.stored(t, member).row)

	c.verifyConcurrentCreation(t)
	c.verifyGrantRevocation(t, home, source, issuer, shell)
}

func (c namedPropertyWriteContract) verifyConcurrentCreation(t *testing.T) {
	t.Helper()
	const path = "Bundle.Concurrent"
	start := make(chan struct{})
	results := make(chan testenv.HTTPResult, 2)
	for range 2 {
		go func() {
			<-start
			results <- c.send(t, "ancestor", http.MethodPut, path, namedPropertyWriteValue, "", "*")
		}()
	}
	close(start)
	first, second := <-results, <-results
	require.ElementsMatch(t, []int{201, 412}, []int{first.Status, second.Status})
	require.Equal(t, sql.NullString{String: "created", Valid: true}, c.stored(t, path).text)
}

func (c namedPropertyWriteContract) verifyGrantRevocation(t *testing.T, home *sql.DB, source rebac.Grant, issuer, shell string) {
	t.Helper()
	const actor, member = "revokedFullProperty", "Bundle.Reading"
	revoked := storeDeleteElementGrant(t, home, source, "Bundle", actor, rebac.RelationEditor)
	require.True(t, insertGrant(t, home, linkedResourceGrant(t, c.fixture, rebac.TypeAAS, shell, issuer, actor)))
	before := c.stored(t, member)
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, revoked))
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- c.send(t, actor, http.MethodPatch, member, namedPropertyWriteValue, "", "") }()
	waitForDPPDatabaseLock(t, c.fixture, c.fixture.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusNotFound, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
	require.Equal(t, before, c.stored(t, member))
}
