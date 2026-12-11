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
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

func TestProtectedElementRepresentationMatchesNormalHTTP(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "representation_metadata"))
	cfg, publisher, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	base := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/"
	rules := []map[string]any{
		elementReadTestRule("reader", "/submodels/*", ""),
		elementReadTestRule("metadata", base+"C.Group/$metadata", "$sme#semanticId"),
		elementReadTestRule("value", base+"C.Group/$value", "$sme.C.Group.B#value"),
		elementReadTestRule("normal", base+"C.Group", ""),
		elementReadTestRule("masked", "/submodels/*", "$sme#value"),
		elementReadTestRule("empty", "/submodels/*", "$sme.C.Group.A#value", "$sme.C.Group.B#value"),
	}
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "representation-parity")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, subject := range []string{"reader", "metadata", "value", "normal", "masked", "empty", "denied"} {
		for _, path := range []string{"C.Group", "C.Group/$metadata", "C.Group/$value", "C.Group.B/$metadata", "C.Group.B/$value", "C/$value", "C/$value?level=core", "C/$value?extent=withBlobValue", "C.Missing/$metadata", "C.Missing/$value"} {
			want := collectionResponse(ctx, t, legacy, subject, path)
			got := collectionResponse(ctx, t, guarded, subject, path)
			require.Equal(t, want.Code, got.Code, "%s %s: %s", subject, path, got.Body.String())
			requireHTTPBodyParity(t, want, got)
			require.Equal(t, want.Header().Get("Content-Type"), got.Header().Get("Content-Type"))
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		}
	}
	metadata := collectionResponse(ctx, t, guarded, "metadata", "C.Group/$metadata")
	require.Equal(t, http.StatusOK, metadata.Code)
	require.Contains(t, metadata.Body.String(), "Collection description")
	require.NotContains(t, metadata.Body.String(), "semanticId")
	property := collectionResponse(ctx, t, guarded, "reader", "C.Group.B")
	require.Equal(t, http.StatusOK, property.Code)
	require.Contains(t, property.Body.String(), "urn:test:representation:value-id")
	require.Contains(t, property.Body.String(), "Property description")
	value := collectionResponse(ctx, t, guarded, "value", "C.Group/$value")
	require.Equal(t, http.StatusOK, value.Code)
	require.JSONEq(t, `{"A":"data-C.Group.A"}`, value.Body.String())
	for _, check := range []struct{ subject, path, tag string }{{"value", "C.Group/$value", value.Header().Get("ETag")}, {"metadata", "C.Group/$metadata", metadata.Header().Get("ETag")}} {
		require.NotEmpty(t, check.tag)
		got := collectionResponse(ctx, t, guarded, check.subject, check.path, http.Header{"If-None-Match": []string{check.tag}})
		require.Equal(t, http.StatusNotModified, got.Code)
		require.Empty(t, got.Body.Bytes())
	}
	for _, negative := range [][2]string{{"metadata", "C.Group"}, {"metadata", "C.Group/$value"}, {"value", "C.Group/$metadata"}, {"normal", "C.Group/$value"}} {
		require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, guarded, negative[0], negative[1]).Code)
	}
	verifyRepresentationColumns(ctx, t, f, "metadata", "C.Group", "/$metadata", []string{"Group"})
	verifyRepresentationColumns(ctx, t, f, "value", "C.Group", "/$value", []string{"", "A"})
	verifyRepresentationColumns(ctx, t, f, "reader", "C.Group.B", "/$metadata", []string{"B"})
	verifyRepresentationColumns(ctx, t, f, "reader", "C.Group.B", "/$value", []string{""})
	verifyProjectedPropertyReferences(ctx, t, f)
	verifyRepresentationGrant(ctx, t, f, guarded)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "unsupported_collection_child"))
	require.Equal(t, http.StatusOK, collectionResponse(ctx, t, guarded, "metadata", "C.Group/$metadata").Code)
	require.Equal(t, http.StatusServiceUnavailable, collectionResponse(ctx, t, guarded, "reader", "C.Group/$value").Code)
}

func verifyProjectedPropertyReferences(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	const path = "C.Group.B"
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET",
		"path":       "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/" + path,
		"identifier": collectionIdentifier, "elementPath": path, "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}})
	var semantic, valueID []byte
	q := dialect.From(goqu.Func("basyx_enforcement.read_element", collectionIdentifier, path, false)).Select("semantic_payload", "property_value_id")
	recorderSQL(t, tx, q, &semantic, &valueID)
	require.JSONEq(t, `{"type":"ExternalReference","keys":[{"type":"AnnotatedRelationshipElement","value":"urn:test:representation:semantic"}]}`, string(semantic))
	require.JSONEq(t, `{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:test:representation:value-id"}]}`, string(valueID))
}

func verifyRepresentationGrant(ctx context.Context, t *testing.T, f *scopeFixture, guarded http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, guarded, "grantee")
	var resource string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier)), &resource))
	grant := rebac.Grant{ObjectKey: rebac.ElementKey(resource, "C.Group.B"), ObjectType: rebac.TypeElement, ObjectUUID: resource, ElementPath: "C.Group.B",
		Relation: rebac.RelationViewer, SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "grantee"), SubjectIssuer: issuer, SubjectName: "grantee", CreatedBy: "representation-test"}
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), grant))
	for _, suffix := range []string{"/$metadata", "/$value"} {
		require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, signed, "grantee", "C.Group.B"+suffix).Code)
	}
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), grant))
	for _, suffix := range []string{"/$metadata", "/$value"} {
		got := collectionResponse(ctx, t, signed, "grantee", "C.Group.B"+suffix)
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.Equal(t, http.StatusForbidden, collectionResponse(ctx, t, signed, "grantee", "C.Group.A"+suffix).Code)
	}
}

func TestProtectedPropertyRepresentationsKeepTypedValuesAndListMasks(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "property_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "scalar_representation_types"))
	cfg, publisher, reference, guarded := guardedReadFixture(t, f)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"reader": "", "names": "$sme#idShort", "values": "$sme#value"}), "scalar-representations")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, subject := range []string{"reader", "names", "values"} {
		for _, path := range []string{"Pressure/$value", "Pressure/$metadata", "WithKeys/$value", "List[0]/$metadata", "List[0]/$value", "SmallInt/$value", "Short/$value", "Bool/$value", "OverflowByte/$value"} {
			want := elementResponse(ctx, t, reference, subject, "urn:scope:property", path)
			got := elementResponse(ctx, t, guarded, subject, "urn:scope:property", path)
			require.Equal(t, http.StatusOK, want.Code, want.Body.String())
			require.Equal(t, want.Code, got.Code, got.Body.String())
			require.JSONEq(t, want.Body.String(), got.Body.String(), subject+" "+path)
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		}
	}
	verifyScalarProjection(ctx, t, f, "reader", "SmallInt", 6, "42")
	verifyScalarProjection(ctx, t, f, "reader", "Short", 6, "42")
	verifyScalarProjection(ctx, t, f, "reader", "Bool", 2, "true")
	verifyScalarProjection(ctx, t, f, "reader", "OverflowByte", 24, "256")
	verifyScalarProjection(ctx, t, f, "values", "Short", 24, "")
	exponent := elementResponse(ctx, t, guarded, "reader", "urn:scope:property", "Exponent/$value")
	require.Equal(t, http.StatusServiceUnavailable, exponent.Code)
	require.NotContains(t, exponent.Body.String(), "1e+7")
	require.Equal(t, http.StatusOK, elementResponse(ctx, t, guarded, "reader", "urn:scope:property", "Exponent").Code)
	require.Equal(t, http.StatusOK, elementResponse(ctx, t, guarded, "reader", "urn:scope:property", "Exponent/$metadata").Code)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), collectionPolicy(t, map[string]string{"reader": "$sme#valueType"}), "unqualified-type-mask")
	require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")
}

func verifyScalarProjection(ctx context.Context, t *testing.T, f *scopeFixture, subject, path string, expectedKind int, expectedValue string) {
	t.Helper()
	const id = "urn:scope:property"
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(id) + "/submodel-elements/" + path + "/$value",
		"identifier": id, "elementPath": path, "claims": map[string]string{"sub": subject}, "subjectKeys": []string{}})
	var kind int
	var val sql.NullString
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_element", id, path, false)).Select("property_value_type", "property_value"), &kind, &val)
	require.Equal(t, expectedKind, kind)
	require.Equal(t, sql.NullString{String: expectedValue, Valid: expectedValue != ""}, val)
}

func verifyRepresentationColumns(ctx context.Context, t *testing.T, f *scopeFixture, subject, path, suffix string, expectedNames []string) {
	t.Helper()
	db := f.service(t, f.protected, "alpha")
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET",
		"path":       "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/" + path + suffix,
		"identifier": collectionIdentifier, "elementPath": path, "claims": map[string]string{"sub": subject}, "subjectKeys": []string{}})
	source := goqu.Func("basyx_enforcement.read_element", collectionIdentifier, path, false)
	query, args, err := dialect.From(source).Select("id_short", "description", "semantic_payload", "property_value", "property_value_id").Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := tx.QueryContext(ctx, query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var actual []string
	for rows.Next() {
		var name, scalar sql.NullString
		var description, semantic, valueID []byte
		require.NoError(t, rows.Scan(&name, &description, &semantic, &scalar, &valueID))
		actual = append(actual, name.String)
		require.Nil(t, valueID)
		if suffix == "/$metadata" {
			require.False(t, scalar.Valid)
		} else {
			require.Nil(t, description)
			require.Nil(t, semantic)
		}
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, expectedNames, actual)
}
