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

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func linkedSubmodelPutRules() []any {
	const linkedRoute = "/shells/*/submodels/*"
	var rules []any
	add := func(actor, right, route, visible string) {
		rule := elementReadTestRule(actor, route)
		rule["ACL"].(map[string]any)["RIGHTS"] = []string{right}
		if visible != "" {
			rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#idShort", visible)}}
		}
		rules = append(rules, rule)
	}
	for _, spec := range []struct{ actor, right, short string }{
		{"reader", "READ", ""}, {"creator", "CREATE", ""}, {"editor", "UPDATE", ""},
		{"noShell", "UPDATE", ""}, {"storedOnly", "UPDATE", "Before"}, {"proposedOnly", "UPDATE", "After"},
		{"moving", "UPDATE", "Before"}, {"moving", "UPDATE", "After"},
	} {
		add(spec.actor, spec.right, linkedRoute, spec.short)
	}
	for _, mount := range []string{"repository", "environment"} {
		shell := "/shells/" + common.EncodeString("urn:fixture:linked-put:shell:"+mount)
		add("reader", "READ", shell, "")
		for _, actor := range []string{"creator", "editor", "storedOnly", "proposedOnly", "moving", "shellOnly"} {
			add(actor, "UPDATE", shell, "")
		}
	}
	return rules
}

func TestProtectedLinkedSubmodelPut(t *testing.T) {
	f, home, issuer, standalone, composed, _ := directCreateProcesses(t, "aasrepositoryservice", linkedSubmodelPutRules())
	other := f.service(t, f.beta, "beta")
	for _, mount := range []struct {
		name string
		api  environmentReadClient
	}{{"repository", standalone}, {"environment", composed}} {
		t.Run(mount.name, func(t *testing.T) {
			shell, linked, unlinked, missing, dangling := seedLinkedSubmodelPut(t, f, mount.name)
			checkLinkedSubmodelPutExisting(t, f, mount.api, shell, linked)
			checkLinkedSubmodelPutAuthority(t, f, home, other, issuer, mount.api, shell, unlinked)
			checkLinkedSubmodelPutCreation(t, f, home, issuer, mount.api, shell, missing, dangling)
		})
	}
}

func linkedSubmodelPutGraph(id, caption, value string, reordered bool) map[string]any {
	prop := putGraphProperty("Reading", value)
	bundle := map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Group",
		"value": []any{putGraphProperty("Nested", "retained")}}
	elements := []any{prop, bundle}
	if reordered {
		elements = []any{bundle, prop}
	}
	return map[string]any{"modelType": "Submodel", "id": id, "idShort": caption, "kind": "Instance", "submodelElements": elements}
}

func seedLinkedSubmodelPut(t *testing.T, f *scopeFixture, mount string) (shell, linked, unlinked, missing, dangling string) {
	t.Helper()
	prefix := "urn:fixture:linked-put:"
	shell, linked, unlinked, missing, dangling = prefix+"shell:"+mount, prefix+"linked:"+mount, prefix+"unlinked:"+mount,
		prefix+"missing:"+mount, prefix+"dangling:"+mount
	for _, id := range []string{linked, unlinked} {
		sm, err := jsonization.SubmodelFromJsonable(linkedSubmodelPutGraph(id, "Before", "old", false))
		require.NoError(t, err)
		storeMetadataFixture(t, f, sm)
	}
	var refs []types.IReference
	for _, id := range []string{linked, dangling} {
		refs = append(refs, types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)}))
	}
	seedAppendShell(t, f, shell, "PutShell", refs)
	return shell, linked, unlinked, missing, dangling
}

func checkLinkedSubmodelPutExisting(t *testing.T, f *scopeFixture, api environmentReadClient, shell, target string) {
	t.Helper()
	path := linkedFullPath(shell, target)
	before := linkedSubmodelPutGraph(target, "Before", "old", false)
	proposed := linkedSubmodelPutGraph(target, "After", "new", true)
	tag := readDirectSubmodelPut(t, api, path)
	current, references := directSubmodelPutRows(t, f, target), snapshotAppendState(t, f, shell)
	invalid := linkedSubmodelPutGraph(target, "not A valid idShort", "old", false)
	for _, test := range []struct {
		actor  string
		status int
	}{{"noShell", http.StatusForbidden}, {"editor", http.StatusBadRequest}} {
		got := directSubmodelPutRequest(t, api, test.actor, path, invalid, tag, false)
		require.Equal(t, test.status, got.Status, string(got.Body))
		require.Equal(t, current, directSubmodelPutRows(t, f, target))
		require.Equal(t, references, snapshotAppendState(t, f, shell))
	}
	for _, c := range []struct {
		actor, tag string
		status     int
	}{
		{"shellOnly", tag, http.StatusForbidden}, {"noShell", tag, http.StatusForbidden},
		{"storedOnly", `"stale"`, http.StatusForbidden}, {"proposedOnly", `"stale"`, http.StatusForbidden},
		{"editor", `"stale"`, http.StatusPreconditionFailed},
	} {
		got := directSubmodelPutRequest(t, api, c.actor, path, proposed, c.tag, false)
		require.Equal(t, c.status, got.Status, "%s: %s", c.actor, got.Body)
		require.Equal(t, current, directSubmodelPutRows(t, f, target))
		require.Equal(t, references, snapshotAppendState(t, f, shell))
	}
	unchanged := directSubmodelPutRequest(t, api, "editor", path, before, tag, false)
	require.Equal(t, http.StatusNoContent, unchanged.Status, string(unchanged.Body))
	require.Equal(t, current, directSubmodelPutRows(t, f, target))
	require.Equal(t, references, snapshotAppendState(t, f, shell))
	changed := directSubmodelPutRequest(t, api, "moving", path, proposed, tag, false)
	require.Equal(t, http.StatusNoContent, changed.Status, string(changed.Body))
	require.Empty(t, changed.Header.Get("ETag"))
	require.NotEqual(t, tag, readDirectSubmodelPut(t, api, path))
	require.Equal(t, references.references, appendStoredRefs(t, f, shell))
	require.Equal(t, references.revision.Int64, appendRootRevision(t, f, shell))
}

func checkLinkedSubmodelPutAuthority(t *testing.T, f *scopeFixture, home, other *sql.DB, issuer string,
	api environmentReadClient, shell, target string,
) {
	t.Helper()
	var revoked rebac.Grant
	for _, grant := range []struct {
		db    *sql.DB
		actor string
	}{{home, "scoped"}, {home, "revoked"}, {other, "foreign"}} {
		parent := linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, grant.actor)
		parent.Relation = rebac.RelationEditor
		member := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, grant.actor)
		member.Relation = rebac.RelationEditor
		require.True(t, insertGrant(t, grant.db, parent))
		require.True(t, insertGrant(t, grant.db, member))
		if grant.actor == "revoked" {
			revoked = parent
		}
	}
	path, doc := linkedFullPath(shell, target), linkedSubmodelPutGraph(target, "Before", "old", false)
	current, references := directSubmodelPutRows(t, f, target), snapshotAppendState(t, f, shell)
	outside := directSubmodelPutRequest(t, api, "foreign", path, doc, "", false)
	require.Equal(t, http.StatusForbidden, outside.Status, string(outside.Body))
	stale := directSubmodelPutRequest(t, api, "scoped", path, doc, `"stale"`, false)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	tx, err := home.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, revoked))
	done := make(chan testenv.HTTPResult, 1)
	go func() { done <- directSubmodelPutRequest(t, api, "revoked", path, doc, "", false) }()
	waitForDPPDatabaseLock(t, f, f.old, sessionPID(t, tx), done)
	require.NoError(t, tx.Commit())
	denied := <-done
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Equal(t, references, snapshotAppendState(t, f, shell))
	allowed := directSubmodelPutRequest(t, api, "scoped", path, doc, "", false)
	require.Equal(t, http.StatusNoContent, allowed.Status, string(allowed.Body))
	require.Equal(t, current, directSubmodelPutRows(t, f, target))
	require.Less(t, references.revision.Int64, appendRootRevision(t, f, shell))
	require.Len(t, appendStoredRefs(t, f, shell), len(references.references)+1)
}

func checkLinkedSubmodelPutCreation(t *testing.T, f *scopeFixture, home *sql.DB, issuer string,
	api environmentReadClient, shell, missing, dangling string,
) {
	t.Helper()
	initial := snapshotAppendState(t, f, shell)
	for _, target := range []string{dangling, missing} {
		path, doc := linkedFullPath(shell, target), linkedSubmodelPutGraph(target, "Before", "old", false)
		stale := directSubmodelPutRequest(t, api, "creator", path, doc, "*", false)
		require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
		require.Zero(t, countCreatedRows(t, f.db, target))
		require.Equal(t, initial, snapshotAppendState(t, f, shell))
		created := directSubmodelPutRequest(t, api, "creator", path, doc, "", true)
		require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
		require.Equal(t, api.base+path, created.Header.Get("Location"))
		require.Empty(t, created.Header.Get("ETag"))
		resource := linkedResourceGrant(t, f, rebac.TypeSubmodel, target, issuer, "creator")
		owners := mustGrants(t, home, resource.ObjectKey)
		require.Len(t, owners, 1)
		require.Equal(t, rebac.RelationOwner, owners[0].Relation)
		require.Equal(t, resource.SubjectKey, owners[0].SubjectKey)
		if target == dangling {
			require.Equal(t, initial.references, appendStoredRefs(t, f, shell))
			require.Equal(t, initial.revision.Int64, appendRootRevision(t, f, shell))
			initial = snapshotAppendState(t, f, shell)
		} else {
			require.Len(t, appendStoredRefs(t, f, shell), len(initial.references)+1)
		}
	}
}
