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

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/stretchr/testify/require"
)

const (
	decoratedAssetShell = "urn:fixture:shell:decorated"
	publishedBatchValue = "public-B <sample> \"München\" & lot\n2"
)

func decoratedAssetPath() string {
	return "/shells/" + common.EncodeString(decoratedAssetShell) + "/asset-information"
}

func publicAssetReference(key, nested string) types.IReference {
	ref := types.NewReference(types.ReferenceTypesExternalReference, []types.IKey{types.NewKey(types.KeyTypesGlobalReference, "urn:public:"+key)})
	if nested != "" {
		ref.SetReferredSemanticID(publicAssetReference(nested, ""))
	}
	return ref
}

func storeDecoratedAssetFixture(t *testing.T, f *scopeFixture) {
	t.Helper()
	info := types.NewAssetInformation(types.AssetKindInstance)
	global := "urn:public:asset"
	info.SetGlobalAssetID(&global)
	serial := types.NewSpecificAssetID("serial", "public-A")
	serial.SetSemanticID(publicAssetReference("semantic", "semantic-parent"))
	serial.SetExternalSubjectID(publicAssetReference("subject", "subject-parent"))
	serial.SetSupplementalSemanticIDs([]types.IReference{publicAssetReference("supplemental-A", "supplemental-parent"), publicAssetReference("supplemental-B", "")})
	info.SetSpecificAssetIDs([]types.ISpecificAssetID{serial, types.NewSpecificAssetID("batch", publishedBatchValue)})
	name := "PublishedDecorated"
	model := types.NewAssetAdministrationShell(decoratedAssetShell, info)
	model.SetIDShort(&name)
	persistShellFixture(t, f, model)
}

func decoratedAssetRules() []map[string]any {
	const list = "$aas#assetInformation.specificAssetIds[]"
	const subject = list + ".externalSubjectId"
	path := decoratedAssetPath()
	rules := []map[string]any{
		elementReadTestRule("readDecorated", path), elementReadTestRule("hideDecorated", path, list),
		elementReadTestRule("hideSubject", path, subject), elementReadTestRule("hideSubjectKeys", path, subject+".keys[]"),
		elementReadTestRule("unionDecorated", path, subject), elementReadTestRule("unionDecorated", path, subject+".keys[]"),
	}
	for _, actor := range []string{"parentAndSubject", "restoredSubject"} {
		rules = append(rules, elementReadTestRule(actor, path, list), elementReadTestRule(actor, path, subject))
	}
	rules = append(rules, elementReadTestRule("restoredSubject", path))
	for _, actor := range []string{"subjectConditionVisible", "subjectConditionHidden"} {
		rule := elementReadTestRule(actor, path)
		rule["FILTER"] = map[string]any{"FRAGMENT": subject, "CONDITION": map[string]any{"$eq": []any{
			map[string]any{"$attribute": map[string]string{"CLAIM": "sub"}}, map[string]string{"$strVal": "subjectConditionVisible"},
		}}}
		rules = append(rules, rule)
	}
	return rules
}

func expectedDecoratedAssets(t *testing.T, actor string) []byte {
	t.Helper()
	reference := func(value string) map[string]any {
		return map[string]any{"type": "ExternalReference", "keys": []map[string]string{{"type": "GlobalReference", "value": "urn:public:" + value}}}
	}
	nested := func(name, parent string) map[string]any {
		ref := reference(name)
		ref["referredSemanticId"] = reference(parent)
		return ref
	}
	serial := map[string]any{"name": "serial", "value": "public-A", "semanticId": nested("semantic", "semantic-parent"),
		"supplementalSemanticIds": []map[string]any{nested("supplemental-A", "supplemental-parent"), reference("supplemental-B")}}
	if actor != "hideSubject" && actor != "hideSubjectKeys" && actor != "subjectConditionHidden" {
		serial["externalSubjectId"] = nested("subject", "subject-parent")
	}
	body := map[string]any{"assetKind": "Instance", "globalAssetId": "urn:public:asset"}
	if actor != "hideDecorated" {
		body["specificAssetIds"] = []map[string]any{serial, {"name": "batch", "value": publishedBatchValue}}
	}
	out, err := json.Marshal(body)
	require.NoError(t, err)
	return out
}

func checkDecoratedAssetInfo(t *testing.T, get func(string, string, string) (int, string, []byte)) {
	t.Helper()
	for _, actor := range []string{"readDecorated", "hideDecorated", "hideSubject", "hideSubjectKeys", "restoredSubject", "subjectConditionVisible", "subjectConditionHidden"} {
		status, etag, body := get(actor, decoratedAssetPath(), "")
		require.Equal(t, http.StatusOK, status, string(body))
		require.JSONEq(t, string(expectedDecoratedAssets(t, actor)), string(body), actor)
		require.NotEmpty(t, etag)
		same, returned, empty := get(actor, decoratedAssetPath(), etag)
		require.Equal(t, http.StatusNotModified, same)
		require.Equal(t, etag, returned)
		require.Empty(t, empty)
	}
	status, fullTag, fullBody := get("restoredSubject", decoratedAssetPath(), "")
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, fullTag)
	status, expectedTag, expectedBody := get("hideSubject", decoratedAssetPath(), "")
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, expectedTag)
	require.NotEqual(t, fullBody, expectedBody)
	require.NotEqual(t, fullTag, expectedTag)
	for _, actor := range []string{"unionDecorated", "parentAndSubject"} {
		status, tag, body := get(actor, decoratedAssetPath(), "")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, expectedBody, body, actor)
		require.Equal(t, expectedTag, tag, actor)
		cached, tag, body := get(actor, decoratedAssetPath(), fullTag)
		require.Equal(t, expectedTag, tag)
		require.Equal(t, http.StatusOK, cached)
		require.Equal(t, expectedBody, body)
		cached, tag, body = get(actor, decoratedAssetPath(), expectedTag)
		require.Equal(t, http.StatusNotModified, cached)
		require.Equal(t, expectedTag, tag)
		require.Empty(t, body)
	}
}

func checkDecoratedAssetRole(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	login := f.service(t, f.protected, "alpha")
	for _, tc := range []struct{ actor, view string }{{"hideSubject", "hideSubject"}, {"hideDecorated", "hideDecorated"}, {"unionDecorated", "hideSubject"}, {"parentAndSubject", "hideSubject"}, {"restoredSubject", "readDecorated"}} {
		tx, err := login.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": decoratedAssetPath(), "identifier": decoratedAssetShell, "elementPath": "", "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}})
		verifyProjectedAssetRows(t, tx, tc.view)
		for _, name := range []string{"basyx_enforcement.checked_reference(jsonb)", "basyx_enforcement.unqualified_asset_reference()"} {
			var allowed bool
			recorderSQL(t, tx, dialect.Select(goqu.Func("has_function_privilege", f.protected, name, "EXECUTE")), &allowed)
			require.False(t, allowed)
		}
		for _, relation := range []string{"specific_asset_id", "specific_asset_id_payload", "specific_asset_id_external_subject_id_reference", "specific_asset_id_external_subject_id_reference_key", "specific_asset_id_external_subject_id_reference_payload", "specific_asset_id_supplemental_semantic_id_reference", "specific_asset_id_supplemental_semantic_id_reference_key", "specific_asset_id_supplemental_semantic_id_reference_payload"} {
			var allowed bool
			recorderSQL(t, tx, dialect.Select(goqu.Func("has_any_column_privilege", f.protected, "public."+relation, "SELECT")), &allowed)
			require.False(t, allowed, relation)
		}
		require.NoError(t, tx.Rollback())
	}
}

func rejectOutsideAssetRoute(ctx context.Context, t *testing.T, doc *abacpolicy.Repository, guarded http.Handler) {
	t.Helper()
	for _, path := range []string{"/shells/*", "/shells/" + common.EncodeString(decoratedAssetShell) + "/$reference"} {
		rule := elementReadTestRule("readDecorated", path, "$aas#assetInformation.specificAssetIds[].externalSubjectId")
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []any{rule}}})
		require.NoError(t, err)
		_, err = doc.ImportPolicyAndActivate(ctx, raw, "unsupported-asset-mask-route")
		require.ErrorContains(t, err, "ENFORCEMENT-POLICY-FRAGMENT")
		prior := resourceRepresentationRequest(ctx, guarded, "readDecorated", decoratedAssetPath(), "")
		require.Equal(t, http.StatusOK, prior.Code, prior.Body.String())
		require.JSONEq(t, string(expectedDecoratedAssets(t, "readDecorated")), prior.Body.String())
	}
}

func checkAmbiguousExternalSubject(ctx context.Context, t *testing.T, f *scopeFixture, guarded http.Handler) {
	t.Helper()
	id := dialect.From(goqu.T("specific_asset_id").As("s")).
		Join(goqu.T("aas").As("a"), goqu.On(goqu.I("s.asset_information_id").Eq(goqu.I("a.id")))).
		Select(goqu.I("s.id")).Where(goqu.I("a.aas_id").Eq(decoratedAssetShell), goqu.I("s.name").Eq("serial"))
	const alternate = `{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:synthetic:alternate"}]}`
	q, args, err := dialect.Insert("public.specific_asset_id_external_subject_id_reference_payload").
		Rows(goqu.Record{"reference_id": id, "parent_reference_payload": goqu.Cast(goqu.V(alternate), "jsonb")}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(ctx, q, args...)
	require.NoError(t, err)
	blocked := resourceRepresentationRequest(ctx, guarded, "readDecorated", decoratedAssetPath(), "")
	require.Equal(t, http.StatusServiceUnavailable, blocked.Code, blocked.Body.String())
	require.Empty(t, blocked.Header().Get("ETag"))
	masked := resourceRepresentationRequest(ctx, guarded, "hideSubject", decoratedAssetPath(), "")
	require.Equal(t, http.StatusOK, masked.Code, masked.Body.String())
	require.JSONEq(t, string(expectedDecoratedAssets(t, "hideSubject")), masked.Body.String())
}

func verifyProjectedAssetRows(t *testing.T, tx *sql.Tx, actor string) {
	t.Helper()
	var expected map[string]any
	require.NoError(t, json.Unmarshal(expectedDecoratedAssets(t, actor), &expected))
	specific, _ := expected["specificAssetIds"].([]any)
	delete(expected, "specificAssetIds")
	query := dialect.From(goqu.Func("basyx_enforcement.read_shell_asset_information").As("projection")).Select(goqu.Func("json_agg", goqu.Func("row_to_json", goqu.I("projection"))))
	var raw []byte
	recorderSQL(t, tx, query, &raw)
	type row struct {
		Body map[string]any `json:"body"`
		Ord  int64          `json:"ordinal"`
		Part int            `json:"part"`
	}
	var got []row
	require.NoError(t, json.Unmarshal(raw, &got))
	require.NotEmpty(t, got)
	require.Positive(t, got[0].Ord)
	want := []row{{expected, got[0].Ord, 0}}
	var subjects, supplements []row
	for i, element := range specific {
		id := element.(map[string]any)
		slot := int64(i + 1)
		if subject, ok := id["externalSubjectId"].(map[string]any); ok {
			subjects = append(subjects, row{subject, slot, 2})
		}
		if refs, ok := id["supplementalSemanticIds"].([]any); ok {
			for _, ref := range refs {
				supplements = append(supplements, row{ref.(map[string]any), slot, 3})
			}
		}
		delete(id, "externalSubjectId")
		delete(id, "supplementalSemanticIds")
		want = append(want, row{id, slot, 1})
	}
	want = append(want, subjects...)
	want = append(want, supplements...)
	require.Equal(t, want, got)
}
