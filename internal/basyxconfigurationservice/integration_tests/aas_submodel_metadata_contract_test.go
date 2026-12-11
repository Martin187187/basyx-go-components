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

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/FriedJannik/aas-go-sdk/stringification"
	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	smpersistence "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

const metadataID = "urn:test:root:metadata"

const rootMetadataFixture = `{
  "modelType": "Submodel",
  "id": "fixture",
  "idShort": "MetadataFixture",
  "kind": "Instance",
  "category": "source",
  "description": [
    {
      "language": "en",
      "text": "Root description"
    }
  ],
  "displayName": [
    {
      "language": "en",
      "text": "Passport"
    }
  ],
  "administration": {
    "version": "1",
    "revision": "2"
  },
  "semanticId": {
    "type": "ModelReference",
    "keys": [
      {
        "type": "Submodel",
        "value": "urn:test:primary:root"
      },
      {
        "type": "Property",
        "value": "Field"
      }
    ],
    "referredSemanticId": {
      "type": "ExternalReference",
      "keys": [
        {
          "type": "GlobalReference",
          "value": "urn:test:payload:only"
        }
      ]
    }
  },
  "supplementalSemanticIds": [
    {
      "type": "ExternalReference",
      "keys": [
        {
          "type": "GlobalReference",
          "value": "urn:test:extra:1"
        }
      ]
    },
    {
      "type": "ExternalReference",
      "keys": [
        {
          "type": "GlobalReference",
          "value": "urn:test:extra:2"
        }
      ]
    }
  ],
  "extensions": [
    {
      "name": "color",
      "value": "blue"
    }
  ],
  "qualifiers": [
    {
      "type": "origin",
      "valueType": "xs:string",
      "value": "verified"
    }
  ],
  "embeddedDataSpecifications": [
    {
      "dataSpecification": {
        "type": "ExternalReference",
        "keys": [
          {
            "type": "GlobalReference",
            "value": "urn:test:spec"
          }
        ]
      },
      "dataSpecificationContent": {
        "modelType": "DataSpecificationIec61360",
        "preferredName": [
          {
            "language": "en",
            "text": "specification"
          }
        ]
      }
    }
  ],
  "submodelElements": [
    {
      "modelType": "Property",
      "idShort": "ConfidentialChild",
      "valueType": "xs:string",
      "value": "element-value"
    }
  ]
}`

func metadataFixture(t *testing.T, id string) map[string]any {
	t.Helper()
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(rootMetadataFixture), &raw))
	raw["id"] = id
	return raw
}

func seedRootMetadata(t *testing.T, f *scopeFixture, id string) {
	t.Helper()
	model, err := jsonization.SubmodelFromJsonable(metadataFixture(t, id))
	require.NoError(t, err)
	storeMetadataFixture(t, f, model)
}

func storeMetadataFixture(t *testing.T, f *scopeFixture, model types.ISubmodel) {
	t.Helper()
	db, err := smpersistence.NewSubmodelDatabaseFromDB(f.db, nil, "off")
	require.NoError(t, err)
	require.NoError(t, db.CreateSubmodel(common.ContextWithConfig(t.Context(), &common.Config{}), model))
}

func removeMetadataReferencePayload(t *testing.T, f *scopeFixture, id string) {
	t.Helper()
	model := dialect.From("public.submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(id))
	query, args, err := dialect.Delete("public.submodel_semantic_id_reference_payload").Where(goqu.C("reference_id").In(model)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
}

func rootMetadataRules(id string) []map[string]any {
	path := "/submodels/" + common.EncodeString(id) + "/$metadata"
	dynamic := elementReadTestRule("maskOn", path)
	second := elementReadTestRule("maskOff", path)
	dynamic["FORMULA"] = map[string]any{"$or": []any{dynamic["FORMULA"], second["FORMULA"]}}
	dynamic["FILTER"] = map[string]any{"FRAGMENT": "$sm#idShort", "CONDITION": map[string]any{"$eq": []any{map[string]any{"$attribute": map[string]string{"CLAIM": "sub"}}, map[string]string{"$strVal": "maskOn"}}}}
	supplementalVisible := elementReadTestRule("positiveSupp", path, "$sm#supplementalSemanticIds[]")
	supplementalVisible["FILTER"].(map[string]any)["CONDITION"] = map[string]bool{"$boolean": true}
	return []map[string]any{
		supplementalVisible, elementReadTestRule("overlapSupp", path, "$sm#supplementalSemanticIds[]"), elementReadTestRule("overlapSupp", path, "$sm#semanticId"), dynamic, elementReadTestRule("reader", "/submodels/*"), elementReadTestRule("metadata", path),
		elementReadTestRule("idShort", path, "$sm#idShort"), elementReadTestRule("semantic", path, "$sm#semanticId"),
		elementReadTestRule("supplemental", path, "$sm#supplementalSemanticIds[]"),
		elementReadTestRule("first", path, "$sm#semanticId.keys[0]"),
		elementReadTestRule("overlap", path, "$sm#idShort"), elementReadTestRule("overlap", path, "$sm#semanticId"),
	}
}

func TestLegacySubmodelMetadataContract(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{metadataID, metadataID + ":normalized"} {
		seedRootMetadata(t, f, id)
	}
	removeMetadataReferencePayload(t, f, metadataID+":normalized")
	routes := chi.NewRouter()
	for _, suffix := range []string{"/$metadata", "/$reference"} {
		routes.Get("/submodels/{submodelIdentifier}"+suffix, func(http.ResponseWriter, *http.Request) {})
	}
	doc, err := abacpolicy.NewRepository(f.db, "alpha", routes, "")
	require.NoError(t, err)
	rootPath := "/submodels/" + common.EncodeString(metadataID) + "/$metadata"
	rules := append(rootMetadataRules(metadataID), elementReadTestRule("firstExtra", rootPath, "$sm#supplementalSemanticIds[0]"))
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = doc.ImportPolicyAndActivate(t.Context(), raw, "legacy-root-metadata")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{ABAC: common.ABACConfig{Enabled: true}, General: common.GeneralConfig{EnableImplicitCasts: true}})
	router := guardedTestRouter(t, f, doc, nil, false)
	for _, actor := range []string{"reader", "metadata", "idShort", "semantic", "supplemental", "overlap", "overlapSupp", "positiveSupp", "maskOn", "maskOff", "firstExtra"} {
		got := submodelRepresentationRequest(ctx, router, actor, metadataID, "/$metadata", "")
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		require.NotEmpty(t, got.Header().Get("ETag"))
		expected := metadataFixture(t, metadataID)
		delete(expected, "submodelElements")
		switch actor {
		case "idShort", "maskOff":
			delete(expected, "idShort")
		case "semantic":
			delete(expected, "semanticId")
		case "supplemental":
			delete(expected, "supplementalSemanticIds")
		case "firstExtra":
			expected["supplementalSemanticIds"] = expected["supplementalSemanticIds"].([]any)[1:]
		}
		raw, err := json.Marshal(expected)
		require.NoError(t, err)
		require.JSONEq(t, string(raw), got.Body.String(), actor)
	}
	first := submodelRepresentationRequest(ctx, router, "first", metadataID, "/$metadata", "")
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var masked map[string]any
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &masked))
	require.Len(t, masked["semanticId"].(map[string]any)["keys"], 1)
	require.Equal(t, http.StatusForbidden, submodelRepresentationRequest(ctx, router, "denied", metadataID, "/$metadata", "").Code)
	normalized := submodelRepresentationRequest(ctx, router, "reader", metadataID+":normalized", "/$metadata", "")
	require.Equal(t, http.StatusOK, normalized.Code, normalized.Body.String())
	expected := metadataFixture(t, metadataID+":normalized")
	delete(expected, "submodelElements")
	delete(expected["semanticId"].(map[string]any), "referredSemanticId")
	raw, err = json.Marshal(expected)
	require.NoError(t, err)
	require.JSONEq(t, string(raw), normalized.Body.String())
	require.Equal(t, http.StatusForbidden, submodelRepresentationRequest(ctx, router, "metadata", metadataID, "/$reference", "").Code)
	require.Equal(t, http.StatusNotFound, submodelRepresentationRequest(ctx, router, "reader", "urn:missing", "/$metadata", "").Code)
}

func TestProtectedSubmodelMetadataMatchesNormalHTTP(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{metadataID, metadataID + ":normalized"} {
		seedRootMetadata(t, f, id)
	}
	removeMetadataReferencePayload(t, f, metadataID+":normalized")
	cfg, doc, legacy, guarded := guardedReadFixtureAt(t, f, nil, true)
	rules := rootMetadataRules(metadataID)
	maskPath := "/submodels/" + common.EncodeString(metadataID) + "/$metadata"
	rules = append(rules, elementReadTestRule("masked", maskPath, "$sm#idShort", "$sm#semanticId", "$sm#supplementalSemanticIds[]"))
	rules = append(rules, elementReadTestRule("one", maskPath, "$sm#semanticId.keys[0]"), elementReadTestRule("one", maskPath, "$sm#semanticId.keys[1]"),
		elementReadTestRule("both", maskPath, "$sm#semanticId.keys[0]", "$sm#semanticId.keys[1]"),
		elementReadTestRule("first", "/submodels/"+common.EncodeString(metadataID+":normalized")+"/$metadata", "$sm#semanticId.keys[0]"))
	publish := func(items []map[string]any) error {
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": items}})
		require.NoError(t, err)
		_, err = doc.ImportPolicyAndActivate(t.Context(), raw, "root-metadata")
		return err
	}
	require.NoError(t, publish(rules))
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, actor := range []string{"reader", "metadata", "idShort", "semantic", "supplemental", "overlap", "positiveSupp", "overlapSupp", "maskOn", "maskOff", "masked", "denied"} {
		for _, id := range []string{metadataID, metadataID + ":normalized", "urn:missing"} {
			want := submodelRepresentationRequest(ctx, legacy, actor, id, "/$metadata", "")
			got := submodelRepresentationRequest(ctx, guarded, actor, id, "/$metadata", "")
			require.Equal(t, want.Code, got.Code, "%s %s: %s", actor, id, got.Body.String())
			requireHTTPBodyParity(t, want, got)
			require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
			if got.Code == http.StatusOK {
				tag := got.Header().Get("ETag")
				require.NotEmpty(t, tag)
				same := submodelRepresentationRequest(ctx, guarded, actor, id, "/$metadata", tag)
				require.Equal(t, http.StatusNotModified, same.Code)
				require.Empty(t, same.Body.Bytes())
			}
		}
	}
	require.Equal(t, http.StatusForbidden, submodelRepresentationRequest(ctx, guarded, "metadata", metadataID, "/$reference", "").Code)
	require.Contains(t, submodelRepresentationRequest(ctx, guarded, "reader", metadataID, "/$metadata", "").Body.String(), "urn:test:payload:only")
	verifyIndexedMetadataKey(ctx, t, f, guarded, legacy)
	verifyRootMetadataScopedGrant(ctx, t, f, guarded)
	checkRootMetadataProjection(ctx, t, f)
	verifyRootMetadataEnvelope(ctx, t, f)
	for _, kind := range types.LiteralsOfKeyTypes {
		var label string
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("basyx_enforcement.root_key_type", int(kind))), &label))
		require.Equal(t, stringification.MustKeyTypesToString(kind), label)
	}
	require.ErrorContains(t, publish(append(rules, elementReadTestRule("wide", "/submodels/*", "$sm#semanticId.keys[0]"))), "ENFORCEMENT-POLICY-FRAGMENT")
	require.ErrorContains(t, publish(append(rules, elementReadTestRule("fine", maskPath, "$sm#supplementalSemanticIds[0]"))), "ENFORCEMENT-POLICY-FRAGMENT")
	owner := dialect.From("public.submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(metadataID))
	target := dialect.From("public.submodel_semantic_id_reference_payload").Select("reference_id", goqu.Cast(goqu.V(`{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:test:different"}]}`), "jsonb")).Where(goqu.C("reference_id").In(owner))
	cp, args, err := dialect.Insert("public.submodel_semantic_id_reference_payload").Cols("reference_id", "parent_reference_payload").FromQuery(target).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), cp, args...)
	require.NoError(t, err)
	ambiguous := submodelRepresentationRequest(ctx, guarded, "reader", metadataID, "/$metadata", "")
	require.Equal(t, http.StatusServiceUnavailable, ambiguous.Code, ambiguous.Body.String())
	require.Equal(t, http.StatusOK, submodelRepresentationRequest(ctx, guarded, "semantic", metadataID, "/$metadata", "").Code)
	require.Equal(t, http.StatusOK, submodelRepresentationRequest(ctx, guarded, "reader", metadataID, "/$reference", "").Code)
}

func verifyIndexedMetadataKey(ctx context.Context, t *testing.T, f *scopeFixture, guarded, legacy http.Handler) {
	t.Helper()
	const hidden = "urn:test:primary:root"
	for _, tc := range []struct{ actor, id string }{{"first", metadataID}, {"first", metadataID + ":normalized"}, {"both", metadataID}, {"one", metadataID}} {
		want := submodelRepresentationRequest(ctx, legacy, tc.actor, tc.id, "/$metadata", "")
		got := submodelRepresentationRequest(ctx, guarded, tc.actor, tc.id, "/$metadata", "")
		require.Equal(t, http.StatusOK, want.Code, want.Body.String())
		require.Equal(t, http.StatusOK, got.Code, got.Body.String())
		requireHTTPBodyParity(t, want, got)
		require.Equal(t, want.Header().Get("ETag"), got.Header().Get("ETag"))
		if tc.actor == "first" {
			require.NotContains(t, got.Body.String(), hidden)
			require.Contains(t, got.Body.String(), "Field")
			if tc.id == metadataID {
				var payload map[string]any
				require.NoError(t, json.Unmarshal(got.Body.Bytes(), &payload))
				semantic := payload["semanticId"].(map[string]any)
				nested := semantic["referredSemanticId"].(map[string]any)
				require.Equal(t, semantic["keys"], nested["keys"])
				require.Contains(t, nested["referredSemanticId"], "keys")
				require.Contains(t, got.Body.String(), "urn:test:payload:only")
			}
		}
		again := submodelRepresentationRequest(ctx, guarded, tc.actor, tc.id, "/$metadata", got.Header().Get("ETag"))
		require.Equal(t, http.StatusNotModified, again.Code)
	}
	signed, issuer := verifiedReadActor(t, guarded, "first")
	g := rebac.Grant{ObjectType: "submodel", Relation: "viewer", SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "first"), SubjectIssuer: issuer, SubjectName: "first", CreatedBy: "root-metadata"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(metadataID)), &g.ObjectUUID))
	g.ObjectKey = "submodel:" + g.ObjectUUID
	pre := submodelRepresentationRequest(ctx, signed, "first", metadataID, "/$metadata", "")
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), g))
	post := submodelRepresentationRequest(ctx, signed, "first", metadataID, "/$metadata", pre.Header().Get("ETag"))
	require.Equal(t, http.StatusOK, post.Code)
	require.Contains(t, post.Body.String(), hidden)
	tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": "/submodels/" + common.EncodeString(metadataID) + "/$metadata",
		"identifier": metadataID, "elementPath": "", "claims": map[string]string{"sub": "first"}, "subjectKeys": []string{}})
	var projected []byte
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_metadata")).Select("semantic_id"), &projected)
	require.NotContains(t, string(projected), hidden)
	require.Contains(t, string(projected), "urn:test:payload:only")
}

func verifyRootMetadataScopedGrant(ctx context.Context, t *testing.T, f *scopeFixture, guarded http.Handler) {
	t.Helper()
	signed, issuer := verifiedReadActor(t, guarded, "masked")
	g := rebac.Grant{ObjectType: "submodel", Relation: "viewer", SubjectType: "user", SubjectKey: rebac.UserKey(issuer, "masked"), SubjectIssuer: issuer, SubjectName: "masked", CreatedBy: "root-metadata"}
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(metadataID)), &g.ObjectUUID))
	g.ObjectKey = "submodel:" + g.ObjectUUID
	alpha := f.service(t, f.alpha, "alpha")
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	child := g
	child.ObjectType, child.ElementPath = rebac.TypeElement, "ConfidentialChild"
	child.ObjectKey = rebac.ElementKey(g.ObjectUUID, child.ElementPath)
	require.True(t, insertGrant(t, alpha, child))
	prior := submodelRepresentationRequest(ctx, signed, "masked", metadataID, "/$metadata", "")
	require.Equal(t, http.StatusOK, prior.Code, prior.Body.String())
	require.NotContains(t, prior.Body.String(), "urn:test:primary:root")
	require.True(t, insertGrant(t, alpha, g))
	allowed := submodelRepresentationRequest(ctx, signed, "masked", metadataID, "/$metadata", prior.Header().Get("ETag"))
	require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
	for _, visible := range []string{"MetadataFixture", "urn:test:primary:root", "urn:test:extra:2"} {
		require.Contains(t, allowed.Body.String(), visible)
	}
	tx, err := alpha.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, rebac.DeleteGrant(ctx, tx, g))
	require.NoError(t, tx.Commit())
	restored := submodelRepresentationRequest(ctx, signed, "masked", metadataID, "/$metadata", allowed.Header().Get("ETag"))
	require.Equal(t, http.StatusOK, restored.Code)
	require.JSONEq(t, prior.Body.String(), restored.Body.String())
}

func TestRootMetadataFormulaUsesScopedOwner(t *testing.T) {
	f := newFixture(t)
	seedRootMetadata(t, f, metadataID)
	unrelated := types.NewSubmodel("urn:test:other:metadata")
	unrelated.SetSemanticID(types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, "urn:test:other:key")}))
	storeMetadataFixture(t, f, unrelated)
	cfg, doc, legacy, guarded := guardedReadFixture(t, f)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		field, value string
		status       int
	}{
		{"$sm#idShort", "MetadataFixture", http.StatusOK},
		{"$sm#semanticId.keys[].value", "Field", http.StatusOK},
		{"$sm#supplementalSemanticIds[].keys[].value", "urn:test:extra:2", http.StatusOK},
		{"$sm#semanticId.keys[].value", "urn:test:extra:2", http.StatusNotFound},
		{"$sm#semanticId.keys[].value", "urn:test:other:key", http.StatusNotFound},
		{"$sme#semanticId.keys[].value", "urn:test:primary:root", http.StatusNotFound},
	} {
		rule := elementReadTestRule("semantic", "/submodels/*")
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": tc.field}, {"$strVal": tc.value}}}}}
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
		require.NoError(t, err)
		_, err = doc.ImportPolicyAndActivate(ctx, raw, "root-metadata-field")
		require.NoError(t, err)
		want := submodelRepresentationRequest(ctx, legacy, "semantic", metadataID, "/$metadata", "")
		got := submodelRepresentationRequest(ctx, guarded, "semantic", metadataID, "/$metadata", "")
		require.Equal(t, tc.status, want.Code, "%s %s: %s", tc.field, tc.value, want.Body.String())
		require.Equal(t, want.Code, got.Code, "%s: %s", tc.field, got.Body.String())
		requireHTTPBodyParity(t, want, got)
	}
}

func checkRootMetadataProjection(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, suffix := range []string{"/$reference", "/$metadata"} {
		tx, err := f.service(t, f.protected, "alpha").BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET",
			"path": "/submodels/" + common.EncodeString(metadataID) + suffix, "identifier": metadataID, "elementPath": "", "claims": map[string]string{"sub": "masked"}, "subjectKeys": []string{}})
		var count int
		metadata := goqu.Func("basyx_enforcement.read_submodel_metadata")
		if suffix == "/$reference" {
			recorderSQL(t, tx, dialect.From(metadata).Select(goqu.COUNT("*")), &count)
			require.Zero(t, count)
		} else {
			recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_reference")).Select(goqu.COUNT("*")), &count)
			require.Zero(t, count)
			var raw []byte
			recorderSQL(t, tx, dialect.From(metadata.As("p")).Select(goqu.Func("jsonb_strip_nulls", goqu.Func("to_jsonb", goqu.I("p")))), &raw)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(raw, &fields))
			require.Equal(t, metadataID, fields["identifier"])
			for _, name := range []string{"id_short", "semantic_id", "supplemental_semantic_ids", "submodelElements", "owner_id", "auth_uuid"} {
				require.NotContains(t, fields, name)
			}
			require.NotContains(t, string(raw), "urn:test:payload:only")
			require.NotContains(t, string(raw), "urn:test:extra")
			require.NotContains(t, string(raw), "element-value")
			require.Contains(t, fields, "submodel_revision")
			var private bool
			recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, "basyx_enforcement.root_read_access(jsonb,text,boolean)", "EXECUTE")), &private)
			require.False(t, private)
		}
		require.NoError(t, tx.Rollback())
	}
}

func verifyRootMetadataEnvelope(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	root := "/submodels/" + common.EncodeString(metadataID)
	read := f.service(t, f.protected, "alpha")
	for _, tc := range []struct {
		path, id, method    string
		metadata, reference int
	}{
		{root + "/$metadata", metadataID, http.MethodGet, 1, 0},
		{root + "/$reference", metadataID, http.MethodGet, 0, 1},
		{root + "/$metadata", metadataID + ":normalized", http.MethodGet, 0, 0},
		{root + "/$metadata", metadataID, http.MethodPatch, 0, 0},
	} {
		tx, err := read.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": tc.method, "path": tc.path, "identifier": tc.id, "elementPath": "", "claims": map[string]string{"sub": "reader"}, "subjectKeys": []string{}})
		var metadata, reference int
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_metadata")).Select(goqu.COUNT("*")), &metadata)
		recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.read_submodel_reference")).Select(goqu.COUNT("*")), &reference)
		require.Equal(t, tc.metadata, metadata)
		require.Equal(t, tc.reference, reference)
		require.NoError(t, tx.Rollback())
	}
}
