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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	submodelelements "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence/submodelElements"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func (f *scopeFixture) installSigningKey(t *testing.T, login string) []byte {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "protected-keys.json")
	keyJSON, err := json.Marshal(map[string]string{login: hex.EncodeToString(key)})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyJSON, 0600))
	f.bindingKeysPath = keyFile
	return key
}

func TestProtectedPropertyProjectionMatchesNormalSDKHydration(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_fixture"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "projected_masks"))
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_raw_column"))
	require.ErrorContains(t, f.migrate(t, scopes...), "RAWPRIV")
	require.NoError(t, f.executeFixture(t.Context(), f.db, "revoke_raw_column"))
	require.NoError(t, f.migrate(t, scopes...))
	r := f.service(t, f.protected, "alpha")
	for _, rel := range []string{"public.property_element", "public.submodel", "public.submodel_element_payload",
		"public.abac_policy_versions", "basyx_enforcement.request_key", "basyx_rebac_archive.rebac_audit_event"} {
		var count int
		require.Error(t, readRow(t, r, dialect.From(rel).Select(goqu.COUNT("*")), &count))
	}
	safe := dialect.Select(goqu.Func("basyx_enforcement.protected_reader_safe", "alpha"))
	var safeLogin bool
	require.NoError(t, readRow(t, r, safe, &safeLogin))
	require.True(t, safeLogin)
	for _, change := range []struct {
		grant, revoke string
	}{
		{"grant_unlisted_read_capability", "revoke_unlisted_read_capability"},
		{"grant_writer_operation_to_reader", "revoke_writer_operation_from_reader"},
	} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, change.grant))
		require.NoError(t, readRow(t, r, safe, &safeLogin))
		require.False(t, safeLogin)
		require.NoError(t, f.executeFixture(t.Context(), f.db, change.revoke))
		require.NoError(t, readRow(t, r, safe, &safeLogin))
		require.True(t, safeLogin)
	}
	require.NoError(t, readRow(t, f.service(t, f.alpha, "alpha"), safe, &safeLogin))
	require.False(t, safeLogin)
	tx, err := r.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	read := func(path string) (types.ISubmodelElement, error) {
		const id = "urn:scope:property"
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(id) + "/submodel-elements/" + path,
			"identifier": id, "elementPath": path, "claims": map[string]any{"sub": "reader"}, "subjectKeys": []string{}})
		return submodelelements.ReadProtectedElement(ctx, tx, id, path, "deep")
	}
	for _, path := range []string{"Pressure", "WithKeys"} {
		normal, err := submodelelements.GetSubmodelElementByIDShortOrPath(ctx, f.db, "urn:scope:property", path, true, "deep")
		require.NoError(t, err)
		protected, err := read(path)
		require.NoError(t, err)
		want, err := jsonization.ToJsonable(normal)
		require.NoError(t, err)
		got, err := jsonization.ToJsonable(protected)
		require.NoError(t, err)
		require.Equal(t, want, got, path)
	}
	masked, err := read("List[0]")
	require.NoError(t, err)
	require.Nil(t, masked.(types.IProperty).Value())
	require.Nil(t, masked.IDShort())
	require.Nil(t, masked.SemanticID())
	for _, path := range []string{"Hidden", "Missing", "List"} {
		_, err = read(path)
		require.ErrorContains(t, err, "not found")
	}
	require.NoError(t, tx.Commit())
	require.NoError(t, f.executeFixture(t.Context(), f.db, "grant_raw_column"))
	require.NoError(t, readRow(t, r, safe, &safeLogin))
	require.False(t, safeLogin)
}

func TestDatabaseOwnerPublishesPropertyPolicyRequiringSignedTarget(t *testing.T) {
	f := newMigrationFixture(t, true)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "protected_policy"))
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	r := f.service(t, f.protected, "alpha")
	const id = "urn:scope:property"
	run := func(subject, path, requested string, key []byte) (types.ISubmodelElement, error) {
		t.Helper()
		tx, err := r.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(id) + "/submodel-elements/" + path,
			"identifier": id, "elementPath": path, "claims": map[string]any{"sub": subject}, "subjectKeys": []string{}})
		return submodelelements.ReadProtectedElement(t.Context(), tx, id, requested, "deep")
	}
	value, err := run("allowed", "Pressure", "Pressure", key)
	require.NoError(t, err)
	require.Nil(t, value.(types.IProperty).Value())
	value, err = run("allowed", "WithKeys", "WithKeys", key)
	require.NoError(t, err)
	require.Equal(t, "12.340", *value.(types.IProperty).Value())
	for _, deny := range []struct {
		subject, path, requested string
		key                      []byte
	}{
		{"denied", "WithKeys", "WithKeys", key}, {"allowed", "Pressure", "WithKeys", key}, {"allowed", "Pressure", "Pressure", []byte("wrong")},
	} {
		_, err = run(deny.subject, deny.path, deny.requested, deny.key)
		require.ErrorContains(t, err, "not found")
	}
}

func TestBoundRelationshipPrecedesElementExistence(t *testing.T) {
	f := newMigrationFixture(t, true)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "protected_policy"))
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	const identifier = "urn:scope:property"
	var uuid string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(identifier)), &uuid))
	grant := rebac.Grant{ObjectKey: rebac.ElementKey(uuid, "WithKeys"), ObjectType: rebac.TypeElement, ObjectUUID: uuid, ElementPath: "WithKeys",
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey("fixture", "viewer"), SubjectIssuer: "fixture", SubjectName: "viewer", CreatedBy: "fixture"}
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), grant))
	grant.SubjectKey, grant.SubjectName = rebac.UserKey("fixture", "other-scope"), "other-scope"
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	r := f.service(t, f.protected, "alpha")
	for _, tc := range []struct {
		id, path, subject string
		required          bool
		rows              int
		denied            bool
	}{
		{identifier, "WithKeys", "viewer", true, 1, false},
		{identifier, "WithKeys.Absent", "viewer", true, 0, false},
		{identifier, "Hidden", "viewer", true, 0, true},
		{identifier, "Hidden", "denied", true, 0, true},
		{identifier, "Missing", "denied", true, 0, true},
		{"urn:scope:missing", "WithKeys", "denied", true, 0, true},
		{identifier, "WithKeys", "other-scope", true, 0, true},
		{identifier, "WithKeys", "other-scope", false, 0, false},
	} {
		t.Run(tc.id+"/"+tc.path+"/"+tc.subject+fmt.Sprintf("/required=%v", tc.required), func(t *testing.T) {
			tx, err := r.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			bindReadTestEnvelope(t, tx, key, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(tc.id) + "/submodel-elements/" + tc.path,
				"identifier": tc.id, "elementPath": tc.path, "claims": map[string]any{"sub": tc.subject}, "subjectKeys": []string{rebac.UserKey("fixture", tc.subject)}, "requireRelationship": tc.required})
			query, params, err := dialect.From(goqu.Func("basyx_enforcement.read_element", tc.id, tc.path, false)).Select(goqu.COUNT("*")).Prepared(true).ToSQL()
			require.NoError(t, err)
			var count int
			err = tx.QueryRowContext(t.Context(), query, params...).Scan(&count)
			if tc.denied {
				var failed *pgconn.PgError
				require.ErrorAs(t, err, &failed)
				require.Equal(t, "42501", failed.Code)
				require.Equal(t, "ENFORCEMENT-ELEMENT-RELATIONSHIP", failed.Message)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.rows, count)
		})
	}
}

func signReadTestEnvelope(t *testing.T, tx *sql.Tx, key []byte, request map[string]any) (string, string) {
	t.Helper()
	challenge, args, err := dialect.Select(goqu.Func("basyx_enforcement.request_challenge")).ToSQL()
	require.NoError(t, err)
	var token string
	require.NoError(t, tx.QueryRowContext(t.Context(), challenge, args...).Scan(&token))
	request["challenge"] = token
	body, err := json.Marshal(request)
	require.NoError(t, err)
	sig := hmac.New(sha256.New, key)
	_, err = sig.Write(body)
	require.NoError(t, err)
	return string(body), hex.EncodeToString(sig.Sum(nil))
}

func bindReadTestEnvelope(t *testing.T, tx *sql.Tx, key []byte, request map[string]any) {
	t.Helper()
	body, signature := signReadTestEnvelope(t, tx, key, request)
	set, args, err := dialect.Select(goqu.Func("pg_catalog.set_config", "basyx_enforcement.body", body, true),
		goqu.Func("pg_catalog.set_config", "basyx_enforcement.mac", signature, true)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), set, args...)
	require.NoError(t, err)
}
