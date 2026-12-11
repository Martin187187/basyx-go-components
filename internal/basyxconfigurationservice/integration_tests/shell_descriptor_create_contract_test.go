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
	"strings"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const (
	registeredDescriptorID = "urn:fixture:root-descriptor:registered"
	adoptedDiscoveryID     = "urn:fixture:root-descriptor:adopted-discovery"
	failedDescriptorID     = "urn:fixture:root-descriptor:rollback"
)

func TestRootShellDescriptorCreateScopedDiscoveryState(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": actor, "exp": expiry.Unix()})
	}
	alpha, publisher, env := semanticDescriptorEnvironment(t, f, issuer, true)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), readOwnedMatchPolicyFixture(t, "security_env/access-rules.json"), "stock-root-descriptor-create-state")
	require.NoError(t, err)
	env = append(env, "REBAC_ENABLED=true", "GENERAL_DISCOVERYINTEGRATION=true")
	api := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	beta := f.service(t, f.beta, "beta")
	verifyRootDescriptorRegistration(t, f, alpha, beta, api, issuer)
	verifyIntegratedDiscoveryAdoption(t, f, alpha, beta, api, issuer)
	verifyRootDescriptorWriteRollback(t, f, alpha, api)
}

func verifyRootDescriptorRegistration(t *testing.T, f *scopeFixture, alpha, beta *sql.DB, api environmentReadClient, issuer string) {
	t.Helper()
	creator := grant("repository:aas_descriptor")
	creator.Relation, creator.SubjectIssuer, creator.SubjectName = "creator", issuer, "author"
	creator.SubjectKey = rebac.UserKey(issuer, "author")
	require.True(t, insertGrant(t, alpha, creator))
	before := seedScopedDeleteAudit(t, f, alpha)
	body := shellDescriptorWriteBody(t, registeredDescriptorID, "urn:fixture:created-global-asset", "new-link")
	var input map[string]any
	require.NoError(t, json.Unmarshal(body, &input))
	input["submodelDescriptors"] = []any{map[string]any{"id": wildcardDescriptorChild, "endpoints": []any{
		map[string]any{"interface": "SUBMODEL-3.0", "protocolInformation": map[string]any{"href": "https://example.test/child"}},
	}}}
	body, err := json.Marshal(input)
	require.NoError(t, err)
	response := api.request(t, "author", http.MethodPost, "/shell-descriptors", body, "")
	require.Equal(t, http.StatusCreated, response.Status, string(response.Body))
	require.NotEmpty(t, response.Header.Get("ETag"))
	require.Contains(t, string(response.Body), common.FormatReBACPrincipal(issuer, "author"))
	identity := readRootDescriptorIdentity(t, f, registeredDescriptorID)
	entry := readRootDiscoveryIdentity(t, f, registeredDescriptorID)
	assertRootDescriptorDerivation(t, alpha, entry.uuid, identity.uuid)
	assertRootDescriptorDerivation(t, beta, entry.uuid, "")
	assertIntegratedDescriptorLinks(t, f, identity.id, entry.id, 2)
	var children int
	q := dialect.From("submodel_descriptor").Select(goqu.COUNT("*")).Where(goqu.C("aas_descriptor_id").Eq(identity.id), goqu.C("id").Eq(wildcardDescriptorChild))
	require.NoError(t, readRow(t, f.db, q, &children))
	require.Equal(t, 1, children)
	assertRootDescriptorOwner(t, alpha, identity.uuid, creator.SubjectKey, 1)
	assertRootDescriptorOwner(t, beta, identity.uuid, creator.SubjectKey, 0)
	after, err := rebac.VerifyAuditTrail(t.Context(), alpha, nil, before.HeadHash)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func verifyIntegratedDiscoveryAdoption(t *testing.T, f *scopeFixture, alpha, beta *sql.DB, api environmentReadClient, issuer string) {
	t.Helper()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, adoptedDiscoveryID,
		[]types.ISpecificAssetID{types.NewSpecificAssetID("existing", "existing-link")}))
	original := readRootDiscoveryIdentity(t, f, adoptedDiscoveryID)
	priorOwner := grant(rebac.ResourceKey(rebac.TypeAssetLinks, original.uuid))
	priorOwner.SubjectIssuer, priorOwner.SubjectName = issuer, "discoveryOwner"
	priorOwner.SubjectKey = rebac.UserKey(issuer, "discoveryOwner")
	for _, scope := range []*sql.DB{alpha, beta} {
		require.True(t, insertGrant(t, scope, priorOwner))
	}
	result := api.request(t, "admin", http.MethodPost, "/shell-descriptors", shellDescriptorWriteBody(t, adoptedDiscoveryID, "", "added-link"), "")
	require.Equal(t, http.StatusCreated, result.Status, string(result.Body))
	current := readRootDiscoveryIdentity(t, f, adoptedDiscoveryID)
	require.Equal(t, original, current)
	root := readRootDescriptorIdentity(t, f, adoptedDiscoveryID)
	assertIntegratedDescriptorLinks(t, f, root.id, current.id, 1)
	var standalone int
	q := dialect.From("specific_asset_id").Select(goqu.COUNT("*")).Where(goqu.C("aasref").Eq(current.id),
		goqu.C("descriptor_id").IsNull(), goqu.C("value").Eq("existing-link"))
	require.NoError(t, readRow(t, f.db, q, &standalone))
	require.Equal(t, 1, standalone)
	for _, scope := range []*sql.DB{alpha, beta} {
		assertRootDescriptorDerivation(t, scope, current.uuid, "")
		assertRootDescriptorOwner(t, scope, current.uuid, priorOwner.SubjectKey, 1)
	}
}

func verifyRootDescriptorWriteRollback(t *testing.T, f *scopeFixture, scope *sql.DB, api environmentReadClient) {
	t.Helper()
	head, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, "")
	require.NoError(t, err)
	body := shellDescriptorWriteBody(t, failedDescriptorID, "", strings.Repeat("x", 2049))
	response := api.request(t, "admin", http.MethodPost, "/shell-descriptors", body, "")
	require.Equal(t, http.StatusInternalServerError, response.Status, string(response.Body))
	for table, column := range map[string]string{"aas_descriptor": "id", "aas_identifier": "aasid", "resource_revision": "identifier"} {
		var remaining int
		q := dialect.From(table).Select(goqu.COUNT("*")).Where(goqu.C(column).Eq(failedDescriptorID))
		require.NoError(t, readRow(t, f.db, q, &remaining))
		require.Zero(t, remaining, table)
	}
	verified, err := rebac.VerifyAuditTrail(t.Context(), scope, nil, head.HeadHash)
	require.NoError(t, err)
	require.Equal(t, head, verified)
	var canInsert, canExecute bool
	permissions := dialect.Select(goqu.Func("has_table_privilege", f.old, "public.aas_descriptor", "INSERT"),
		goqu.Func("has_function_privilege", f.old, "basyx_enforcement.create_shell_descriptor(text)", "EXECUTE"))
	q, args, err := permissions.Prepared(true).ToSQL()
	require.NoError(t, err)
	require.NoError(t, f.db.QueryRowContext(t.Context(), q, args...).Scan(&canInsert, &canExecute))
	require.False(t, canInsert)
	require.True(t, canExecute)
}

func verifyDTRDescriptorCreateState(t *testing.T, f *scopeFixture, api environmentReadClient) {
	t.Helper()
	const id = "urn:fixture:dtr-root-descriptor:public-global"
	const global = "urn:fixture:dtr-root-descriptor:global-asset"
	created := time.Date(2026, 3, 10, 9, 0, 0, 123000000, time.UTC)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	require.NoError(t, descriptors.ReplaceSpecificAssetIDsByAASIdentifier(ctx, f.db, id,
		[]types.ISpecificAssetID{types.NewSpecificAssetID("standalone", "dtr-existing-link")}))
	prior := readRootDiscoveryIdentity(t, f, id)
	entry := map[string]any{"id": id, "globalAssetId": global, "createdAt": created.Format(time.RFC3339Nano)}
	body, err := json.Marshal(entry)
	require.NoError(t, err)
	response := api.request(t, "admin", http.MethodPost, "/shell-descriptors", body, "")
	require.Equal(t, http.StatusCreated, response.Status, string(response.Body))
	stored := readRootDescriptorIdentity(t, f, id)
	discovery := readRootDiscoveryIdentity(t, f, id)
	require.Equal(t, prior, discovery)
	assertIntegratedDescriptorLinks(t, f, stored.id, discovery.id, 1)
	var independent int
	existing := dialect.From("specific_asset_id").Select(goqu.COUNT("*")).Where(goqu.C("aasref").Eq(discovery.id),
		goqu.C("descriptor_id").IsNull(), goqu.C("value").Eq("dtr-existing-link"))
	require.NoError(t, readRow(t, f.db, existing, &independent))
	require.Equal(t, 1, independent)
	var createdAt time.Time
	q := dialect.From("aas_descriptor").Select("created_at").Where(goqu.C("descriptor_id").Eq(stored.id))
	require.NoError(t, readRow(t, f.db, q, &createdAt))
	require.True(t, created.Equal(createdAt))
	a := goqu.T("specific_asset_id").As("a")
	k := goqu.T("specific_asset_id_external_subject_id_reference_key").As("k")
	q = dialect.From(a).Join(k, goqu.On(k.Col("reference_id").Eq(a.Col("id")))).Select(k.Col("value")).
		Where(a.Col("name").Eq("globalAssetId"), a.Col("value").Eq(global), a.Col("descriptor_id").Eq(stored.id), a.Col("aasref").Eq(discovery.id))
	var key string
	require.NoError(t, readRow(t, f.db, q, &key))
	require.Equal(t, "PUBLIC_READABLE", key)
}

func shellDescriptorWriteBody(t *testing.T, id, globalID, specificValue string) []byte {
	t.Helper()
	document := map[string]any{"id": id, "specificAssetIds": []map[string]string{{"name": "serial", "value": specificValue}}}
	if globalID != "" {
		document["globalAssetId"] = globalID
	}
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	return raw
}

type rootDescriptorIdentity struct {
	id   int64
	uuid string
}

func readRootDescriptorIdentity(t *testing.T, f *scopeFixture, id string) rootDescriptorIdentity {
	t.Helper()
	a, d := goqu.T("aas_descriptor").As("a"), goqu.T("descriptor").As("d")
	query := dialect.From(a).Join(d, goqu.On(a.Col("descriptor_id").Eq(d.Col("id")))).
		Select(d.Col("id"), goqu.Cast(d.Col("auth_uuid"), "text")).Where(a.Col("id").Eq(id))
	return readRootIdentity(t, f, query)
}

func readRootDiscoveryIdentity(t *testing.T, f *scopeFixture, id string) rootDescriptorIdentity {
	t.Helper()
	query := dialect.From("aas_identifier").Select("id", goqu.Cast(goqu.C("auth_uuid"), "text")).Where(goqu.C("aasid").Eq(id))
	return readRootIdentity(t, f, query)
}

func readRootIdentity(t *testing.T, f *scopeFixture, target *goqu.SelectDataset) rootDescriptorIdentity {
	t.Helper()
	q, args, err := target.Prepared(true).ToSQL()
	require.NoError(t, err)
	var identity rootDescriptorIdentity
	require.NoError(t, f.db.QueryRowContext(t.Context(), q, args...).Scan(&identity.id, &identity.uuid))
	return identity
}

func assertRootDescriptorOwner(t *testing.T, scope *sql.DB, resource, subject string, count int) {
	t.Helper()
	var found int
	q := dialect.From("rebac_grant").Select(goqu.COUNT("*")).Where(goqu.C("object_uuid").Eq(resource),
		goqu.C("subject_key").Eq(subject), goqu.C("relation").Eq("owner"))
	require.NoError(t, readRow(t, scope, q, &found))
	require.Equal(t, count, found)
}

func assertRootDescriptorDerivation(t *testing.T, scope *sql.DB, entryUUID, wantSource string) {
	t.Helper()
	var source string
	q := dialect.From("rebac_derivation").Select(goqu.Cast(goqu.C("source_uuid"), "text")).Where(goqu.C("object_uuid").Eq(entryUUID),
		goqu.C("object_type").Eq("asset_links"), goqu.C("source_type").Eq("aas_descriptor"))
	err := readRow(t, scope, q, &source)
	if wantSource == "" {
		require.ErrorIs(t, err, sql.ErrNoRows)
		return
	}
	require.NoError(t, err)
	require.Equal(t, wantSource, source)
}

func assertIntegratedDescriptorLinks(t *testing.T, f *scopeFixture, descriptorID, entryID int64, count int) {
	t.Helper()
	var found int
	q := dialect.From("specific_asset_id").Select(goqu.COUNT("*")).Where(goqu.C("descriptor_id").Eq(descriptorID), goqu.C("aasref").Eq(entryID))
	require.NoError(t, readRow(t, f.db, q, &found))
	require.Equal(t, count, found)
}
