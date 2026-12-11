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
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const embeddedDeletePrefix = "urn:fixture:embedded-delete:"
const embeddedDeleteOtherParent = embeddedDeletePrefix + "retained-owner"
const embeddedDuplicateOwner = embeddedDeletePrefix + "duplicate-owner"
const embeddedDeleteSourceShell = embeddedDeletePrefix + "source-shell"
const embeddedDeleteReader = "deleteObserver"

func deleteChildID(position int) string {
	return fmt.Sprintf("%s%03d", embeddedDeletePrefix, position)
}

func seedEmbeddedDeleteOwner(t *testing.T, f *scopeFixture, parent string, width int) {
	t.Helper()
	var descriptor model.AssetAdministrationShellDescriptor
	require.NoError(t, descriptor.UnmarshalJSON([]byte(shellPointDocument)))
	descriptor.Id, descriptor.IdShort = parent, "EmbeddedOwner"
	sample := descriptor.SubmodelDescriptors[0]
	descriptor.SubmodelDescriptors = make([]model.SubmodelDescriptor, width)
	for index := range width {
		child := sample
		child.Id, child.IdShort = deleteChildID(index), "Retained"
		if index == 2 {
			child.IdShort = "Authorized"
		}
		descriptor.SubmodelDescriptors[index] = child
	}
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	err := insertShellDescriptorFixture(ctx, f.db, descriptor)
	require.NoError(t, err)
}

func embeddedDeleteRules() []map[string]any {
	claim := func(actor string) map[string]any {
		rule := elementReadTestRule(actor, embeddedRoute)
		rule["ACL"] = map[string]any{
			"ATTRIBUTES": []map[string]string{{"CLAIM": "sub"}}, "RIGHTS": []string{"DELETE"}, "ACCESS": "ALLOW",
		}
		return rule
	}
	withField := func(actor, field, value string) map[string]any {
		rule := claim(actor)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(field, value)}}
		return rule
	}
	masked := claim("embeddedBlindWriter")
	masked["FILTER"] = map[string]any{"FRAGMENT": embeddedChildrenField, "CONDITION": map[string]any{"$boolean": false}}
	return []map[string]any{
		elementReadTestRule(embeddedDeleteReader, embeddedRoute),
		elementReadTestRule("embeddedBlindWriter", embeddedRoute, embeddedChildrenField),
		claim("embeddedWriter"), masked,
		withField("embeddedWrongParent", "$aasdesc#idShort", "UnrelatedOwner"),
		withField("embeddedChildCondition", embeddedChildrenField+".idShort", "Authorized"),
		withField("embeddedIndependent", "$aasdesc#idShort", "UnrelatedOwner"), claim("embeddedIndependent"),
	}
}

func embeddedDeleteEnvironment(t *testing.T, f *scopeFixture, issuer string) []string {
	t.Helper()
	return embeddedMutationEnvironment(t, f, issuer, "embedded-descriptor-delete", embeddedDeleteRules())
}

func embeddedMutationEnvironment(t *testing.T, f *scopeFixture, issuer, source string, rules []map[string]any) []string {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	scopes := f.split()
	scopes[0].StartupPublisher = f.alpha
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{f.reader}, []string{f.protected}, nil
	scopes[0].ProtectedWriters = []string{f.old}
	require.NoError(t, f.migrate(t, scopes...))
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, source)
	require.NoError(t, err)
	dir := t.TempDir()
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	return []string{
		"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"REBAC_ENABLED=true", "ABAC_MANAGEMENT_API_ENABLED=false", "BASYX_HISTORY_MODE=off", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust),
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected),
		"RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected])),
		"RLS_PV_PROTECTED_WRITER_DSN=" + policyProcessDSN(f, f.old),
		"RLS_PV_WRITER_BINDING_KEY_FILE=" + privateFile(t, dir, "writer.key", []byte(keys[f.old])),
	}
}

func TestEmbeddedDescriptorDeleteThroughRestrictedServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	components := []string{"aasregistryservice", "aasenvironmentservice", "digitaltwinregistryservice"}
	for _, part := range components {
		seedEmbeddedDeleteOwner(t, f, embeddedDeletePrefix+part, 106)
	}
	seedEmbeddedDeleteOwner(t, f, embeddedDeleteOtherParent, 106)
	seedEmbeddedDeleteDuplicate(t, f)
	storeShellReferenceFixture(t, f, embeddedDeleteSourceShell, "SourceShell")
	issuer, issue := recorderTestIdentity(t)
	env := embeddedDeleteEnvironment(t, f, issuer)
	clients := make(map[string]environmentReadClient, len(components))
	for _, part := range components {
		client := environmentReadClient{base: startPolicyService(t, processBinary(t, part), env), issue: issue}
		clients[part] = client
		t.Run(part, func(t *testing.T) {
			verifyEmbeddedDeletePolicy(t, client, embeddedDeletePrefix+part)
			verifyEmbeddedDeleteBeyondPage(t, f, client, embeddedDeletePrefix+part)
		})
	}
	verifyEmbeddedDeleteRelationships(t, f, issuer, clients["aasregistryservice"], clients["aasenvironmentservice"], clients["digitaltwinregistryservice"])
	verifyEmbeddedDeleteDuplicate(t, f, clients["aasregistryservice"])
}

func deleteEmbeddedRoute(t *testing.T, client environmentReadClient, actor, parent, child, tag string) testenv.HTTPResult {
	t.Helper()
	return client.request(t, actor, http.MethodDelete, embeddedDeletePath(parent, child), nil, tag)
}

func embeddedDeletePath(parent, child string) string {
	return "/shell-descriptors/" + common.EncodeString(parent) + "/submodel-descriptors/" + common.EncodeString(child)
}

func verifyEmbeddedDeletePolicy(t *testing.T, client environmentReadClient, parent string) {
	t.Helper()
	for _, test := range []struct {
		actor, owner, child, message string
		status                       int
	}{
		{"embeddedOutsider", parent, deleteChildID(0), "", http.StatusForbidden},
		{"embeddedWrongParent", parent, deleteChildID(0), "Submodel Descriptor not found", http.StatusNotFound},
		{"embeddedChildCondition", parent, deleteChildID(1), "Submodel Descriptor not found", http.StatusNotFound},
		{"embeddedWriter", parent, "missing-child", "Submodel Descriptor not found", http.StatusNotFound},
		{"embeddedWriter", "missing-parent", deleteChildID(0), "AAS Descriptor not found", http.StatusNotFound},
		{"embeddedChildCondition", parent, deleteChildID(2), "", http.StatusNoContent},
		{"embeddedIndependent", parent, deleteChildID(3), "", http.StatusNoContent},
		{"embeddedBlindWriter", parent, deleteChildID(4), "", http.StatusNoContent},
	} {
		res := deleteEmbeddedRoute(t, client, test.actor, test.owner, test.child, "")
		require.Equal(t, test.status, res.Status, string(res.Body))
		require.Empty(t, res.Header.Get("ETag"))
		if test.message != "" {
			require.Contains(t, string(res.Body), test.message)
		}
	}
	for _, index := range []int{0, 1} {
		res := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, deleteChildID(index), "")
		require.Equal(t, http.StatusOK, res.Status, string(res.Body))
	}
}

func verifyEmbeddedDeleteBeyondPage(t *testing.T, f *scopeFixture, client environmentReadClient, parent string) {
	t.Helper()
	id := deleteChildID(105)
	before := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, id, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	tag := before.Header.Get("ETag")
	require.NotEmpty(t, tag)
	peerBefore := getAddressedEmbedded(t, client, embeddedDeleteReader, embeddedDeleteOtherParent, id, "")
	require.Equal(t, http.StatusOK, peerBefore.Status, string(peerBefore.Body))
	var baseID int64
	dataset := dialect.From("submodel_descriptor").Join(goqu.T("aas_descriptor"), goqu.On(goqu.I("submodel_descriptor.aas_descriptor_id").Eq(goqu.I("aas_descriptor.descriptor_id")))).
		Select(goqu.I("submodel_descriptor.descriptor_id")).Where(goqu.I("aas_descriptor.id").Eq(parent), goqu.I("submodel_descriptor.id").Eq(id))
	require.NoError(t, readRow(t, f.db, dataset, &baseID))
	stale := deleteEmbeddedRoute(t, client, "embeddedWriter", parent, id, `"stale"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	require.Empty(t, stale.Header.Get("ETag"))
	headers := map[string]string{"If-None-Match": "*", "Authorization": "Bearer " + client.issue("embeddedWriter", "environment-read", time.Now().Add(time.Hour))}
	occupied := testenv.DoHTTP(t, http.MethodDelete, client.base+embeddedDeletePath(parent, id), nil, headers)
	require.Equal(t, http.StatusPreconditionFailed, occupied.Status, string(occupied.Body))
	require.Empty(t, occupied.Header.Get("ETag"))
	unchanged := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, id, "")
	require.Equal(t, tag, unchanged.Header.Get("ETag"))
	siblingBefore := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, deleteChildID(104), "")
	deleted := deleteEmbeddedRoute(t, client, "embeddedWriter", parent, id, tag)
	require.Equal(t, http.StatusNoContent, deleted.Status, string(deleted.Body))
	require.Empty(t, deleted.Header.Get("ETag"))
	missing := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, id, "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	peerAfter := getAddressedEmbedded(t, client, embeddedDeleteReader, embeddedDeleteOtherParent, id, "")
	require.Equal(t, peerBefore.Body, peerAfter.Body)
	require.Equal(t, peerBefore.Header.Get("ETag"), peerAfter.Header.Get("ETag"))
	siblingAfter := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, deleteChildID(104), "")
	require.Equal(t, siblingBefore.Body, siblingAfter.Body)
	require.NotEqual(t, siblingBefore.Header.Get("ETag"), siblingAfter.Header.Get("ETag"))
	verifyEmbeddedDeleteCascade(t, f, baseID)
}

func verifyEmbeddedDeleteCascade(t *testing.T, f *scopeFixture, staleID int64) {
	t.Helper()
	for table, column := range map[string]string{
		"descriptor": "id", "submodel_descriptor": "descriptor_id", "descriptor_payload": "descriptor_id",
		"aas_descriptor_endpoint": "descriptor_id", "submodel_descriptor_semantic_id_reference": "id",
	} {
		var remaining int64
		require.NoError(t, readRow(t, f.db, dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C(column).Eq(staleID)), &remaining))
		require.Zero(t, remaining, table)
	}
}

func embeddedDeleteGrant(t *testing.T, f *scopeFixture, issuer, scopeName, kind, uid, actor, relation string) {
	t.Helper()
	login := f.alpha
	if scopeName == "beta" {
		login = f.beta
	}
	edge := grant(rebac.ResourceKey(kind, uid))
	edge.SubjectIssuer, edge.SubjectName, edge.Relation = issuer, actor, relation
	edge.SubjectKey = rebac.UserKey(issuer, actor)
	require.True(t, insertGrant(t, f.service(t, login, scopeName), edge))
}

func verifyEmbeddedDeleteRelationships(t *testing.T, f *scopeFixture, issuer string, registry, environment, dtr environmentReadClient) {
	t.Helper()
	parent := embeddedDeleteOtherParent
	var uid, source string
	parentQuery := dialect.From("aas_descriptor").Join(goqu.T("descriptor"), goqu.On(goqu.I("aas_descriptor.descriptor_id").Eq(goqu.I("descriptor.id")))).
		Select(goqu.I("descriptor.auth_uuid")).Where(goqu.I("aas_descriptor.id").Eq(parent))
	require.NoError(t, readRow(t, f.db, parentQuery, &uid))
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(embeddedDeleteSourceShell)), &source))
	embeddedDeleteGrant(t, f, issuer, "beta", rebac.TypeAASDescriptor, uid, "embeddedForeignEditor", "editor")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, uid, "embeddedViewer", "viewer")
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, uid, "embeddedEditor", "editor")
	for _, test := range []struct {
		client environmentReadClient
		actor  string
	}{
		{registry, "embeddedForeignEditor"}, {environment, "embeddedViewer"}, {dtr, "embeddedEditor"},
	} {
		res := deleteEmbeddedRoute(t, test.client, test.actor, parent, deleteChildID(0), "")
		require.Equal(t, http.StatusForbidden, res.Status, string(res.Body))
	}
	res := deleteEmbeddedRoute(t, environment, "embeddedEditor", parent, deleteChildID(0), "")
	require.Equal(t, http.StatusNoContent, res.Status, string(res.Body))
	alpha := f.service(t, f.alpha, "alpha")
	insert, args, err := dialect.Insert("rebac_derivation").Rows(goqu.Record{
		"object_type": rebac.TypeAASDescriptor, "object_uuid": uid, "source_type": rebac.TypeAAS, "source_uuid": source,
	}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = alpha.ExecContext(t.Context(), insert, args...)
	require.NoError(t, err)
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAAS, source, "embeddedSourceEditor", "editor")
	derived := deleteEmbeddedRoute(t, registry, "embeddedSourceEditor", parent, deleteChildID(1), "")
	require.Equal(t, http.StatusNoContent, derived.Status, string(derived.Body))
	missing := getAddressedEmbedded(t, environment, embeddedDeleteReader, parent, deleteChildID(1), "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	verifyEmbeddedDeleteRevocation(t, f, issuer, parent, uid, registry)
}

func verifyEmbeddedDeleteRevocation(t *testing.T, f *scopeFixture, issuer, parent, uid string, client environmentReadClient) {
	t.Helper()
	const actor = "embeddedRevokedEditor"
	child := deleteChildID(5)
	before := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, child, "")
	require.Equal(t, http.StatusOK, before.Status, string(before.Body))
	embeddedDeleteGrant(t, f, issuer, "alpha", rebac.TypeAASDescriptor, uid, actor, "editor")
	edge := grant(rebac.ResourceKey(rebac.TypeAASDescriptor, uid))
	edge.SubjectKey, edge.Relation = rebac.UserKey(issuer, actor), "editor"
	alpha := f.service(t, f.alpha, "alpha")
	tx, err := alpha.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(t.Context(), tx, edge))
	result := make(chan testenv.HTTPResult, 1)
	headers := map[string]string{
		"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour)), "If-Match": before.Header.Get("ETag"),
	}
	go func() {
		result <- testenv.DoHTTP(t, http.MethodDelete, client.base+embeddedDeletePath(parent, child), nil, headers)
	}()
	waitForDPPDatabaseBlock(t, f, f.old, result)
	require.NoError(t, tx.Commit())
	rejected := <-result
	require.Equal(t, http.StatusNotFound, rejected.Status, string(rejected.Body))
	require.Empty(t, rejected.Header.Get("ETag"))
	after := getAddressedEmbedded(t, client, embeddedDeleteReader, parent, child, "")
	require.Equal(t, before.Body, after.Body)
	require.Equal(t, before.Header.Get("ETag"), after.Header.Get("ETag"))
}

func seedEmbeddedDeleteDuplicate(t *testing.T, f *scopeFixture) {
	t.Helper()
	seedEmbeddedDeleteOwner(t, f, embeddedDuplicateOwner, 3)
	owner := dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(embeddedDuplicateOwner))
	query, args, err := dialect.Update("submodel_descriptor").Set(goqu.Record{"id": deleteChildID(0)}).
		Where(goqu.C("aas_descriptor_id").Eq(owner), goqu.C("id").Eq(deleteChildID(2))).Prepared(true).ToSQL()
	require.NoError(t, err)
	res, err := f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	count, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
}

func embeddedDuplicateChildNames(t *testing.T, f *scopeFixture) []string {
	t.Helper()
	owner := dialect.From("aas_descriptor").Select("descriptor_id").Where(goqu.C("id").Eq(embeddedDuplicateOwner))
	query, args, err := dialect.From("submodel_descriptor").Select("id_short").
		Where(goqu.C("aas_descriptor_id").Eq(owner), goqu.C("id").Eq(deleteChildID(0))).
		Order(goqu.C("descriptor_id").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := f.db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	names := make([]string, 0, 2)
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, rows.Err())
	return names
}

func verifyEmbeddedDeleteDuplicate(t *testing.T, f *scopeFixture, client environmentReadClient) {
	t.Helper()
	require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
	conditional := deleteEmbeddedRoute(t, client, "embeddedChildCondition", embeddedDuplicateOwner, deleteChildID(0), "")
	require.Equal(t, http.StatusNotFound, conditional.Status, string(conditional.Body))
	require.Empty(t, conditional.Header.Get("ETag"))
	require.Equal(t, []string{"Retained", "Authorized"}, embeddedDuplicateChildNames(t, f))
	first := deleteEmbeddedRoute(t, client, "embeddedWriter", embeddedDuplicateOwner, deleteChildID(0), "")
	require.Equal(t, http.StatusNoContent, first.Status, string(first.Body))
	require.Equal(t, []string{"Authorized"}, embeddedDuplicateChildNames(t, f))
	last := deleteEmbeddedRoute(t, client, "embeddedChildCondition", embeddedDuplicateOwner, deleteChildID(0), "")
	require.Equal(t, http.StatusNoContent, last.Status, string(last.Body))
	require.Empty(t, embeddedDuplicateChildNames(t, f))
}
