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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func shellAssetRules() []map[string]any {
	path := "/shells/" + common.EncodeString(shellReferenceID) + "/asset-information"
	named := elementReadTestRule("infoField", path)
	named["FORMULA"] = map[string]any{"$and": []any{named["FORMULA"], map[string]any{"$eq": []map[string]string{{"$field": "$aas#assetInformation.globalAssetId"}, {"$strVal": "urn:asset:Primary"}}}}}
	return []map[string]any{named, elementReadTestRule("infoOnly", path), elementReadTestRule("infoScalar", path, "$aas#assetInformation.globalAssetId", "$aas#assetInformation.assetType"), elementReadTestRule("infoList", path, "$aas#assetInformation.specificAssetIds[]"), elementReadTestRule("infoUnion", path, "$aas#assetInformation.globalAssetId"), elementReadTestRule("infoUnion", path, "$aas#assetInformation.specificAssetIds[]")}
}

func checkAssetInfo(t *testing.T, get func(string, string, string) (int, string, []byte)) {
	t.Helper()
	checkDecoratedAssetInfo(t, get)
	root := "/shells/" + common.EncodeString(shellReferenceID)
	path := root + "/asset-information"
	for _, actor := range []string{"infoOnly", "infoField", "infoScalar", "infoList", "infoUnion"} {
		status, etag, body := get(actor, path, "")
		require.Equal(t, http.StatusOK, status, string(body))
		require.NotEmpty(t, etag)
		want := map[string]any{"assetKind": "Instance", "assetType": "Component", "globalAssetId": "urn:asset:Primary", "specificAssetIds": []any{map[string]string{"name": "serial", "value": "public-A"}, map[string]string{"name": "batch", "value": "public-B"}}, "defaultThumbnail": map[string]string{"path": "https://assets.example.test/part.png", "contentType": "image/png"}}
		if actor == "infoScalar" {
			delete(want, "assetType")
			delete(want, "globalAssetId")
		}
		if actor == "infoList" {
			delete(want, "specificAssetIds")
		}
		raw, err := json.Marshal(want)
		require.NoError(t, err)
		require.JSONEq(t, string(raw), string(body))
		same, _, empty := get(actor, path, etag)
		require.Equal(t, http.StatusNotModified, same)
		require.Empty(t, empty)
	}
	for _, tc := range []struct {
		actor, path string
		want        int
	}{{"infoOnly", root + "/$reference", 403}, {"exact", path, 403}, {"unknown", path, 403}, {"reader", "/shells/" + base64.URLEncoding.EncodeToString([]byte(shellReferenceID)) + "/asset-information", 200}} {
		status, _, body := get(tc.actor, tc.path, "")
		require.Equal(t, tc.want, status, string(body))
	}
}

func checkAssetRole(ctx context.Context, t *testing.T, f *scopeFixture) {
	t.Helper()
	login := f.service(t, f.protected, "alpha")
	for _, tc := range []struct {
		actor, suffix string
		present       bool
	}{{"infoScalar", "/asset-information", true}, {"infoList", "/asset-information", true}, {"reader", "/$reference", false}} {
		tx, err := login.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, f.testReadKey, map[string]any{"scope": "alpha", "method": "GET", "path": "/shells/" + common.EncodeString(shellReferenceID) + tc.suffix, "identifier": shellReferenceID, "elementPath": "", "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}})
		ds := dialect.From(goqu.Func("basyx_enforcement.read_shell_asset_information"))
		if tc.present {
			var payload []byte
			recorderSQL(t, tx, ds.Select(goqu.Func("json_agg", goqu.C("body"))), &payload)
			if tc.actor == "infoList" {
				require.NotContains(t, string(payload), "public-A")
			} else {
				require.NotContains(t, string(payload), "urn:asset:Primary")
				require.NotContains(t, string(payload), "Component")
			}
		} else {
			var count int
			recorderSQL(t, tx, ds.Select(goqu.COUNT("*")), &count)
			require.Zero(t, count)
		}
		require.NoError(t, tx.Rollback())
	}
}

func checkOptionalSpecificAssetShape(ctx context.Context, t *testing.T, f *scopeFixture, legacy, guarded http.Handler) {
	t.Helper()
	owner := dialect.From("public.aas").Select("id").Where(goqu.C("aas_id").Eq(shellReferenceID))
	var id int64
	require.NoError(t, readRow(t, f.db, dialect.From("public.specific_asset_id").Select("id").Where(goqu.C("asset_information_id").In(owner), goqu.C("name").Eq("serial")), &id))
	const ref = `{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:sample:asset-semantic"}]}`
	payload := goqu.Cast(goqu.V(ref), "jsonb")
	record := goqu.Record{"specific_asset_id": id, "semantic_id_payload": payload}
	q, args, err := dialect.Insert("public.specific_asset_id_payload").Rows(record).OnConflict(goqu.DoUpdate("specific_asset_id", goqu.Record{"semantic_id_payload": payload})).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(ctx, q, args...)
	require.NoError(t, err)
	path := "/shells/" + common.EncodeString(shellReferenceID) + "/asset-information"
	visible := resourceRepresentationRequest(ctx, legacy, "infoOnly", path, "")
	require.Equal(t, 200, visible.Code, visible.Body.String())
	require.Contains(t, visible.Body.String(), "urn:sample:asset-semantic")
	projected := resourceRepresentationRequest(ctx, guarded, "infoOnly", path, "")
	require.Equal(t, 200, projected.Code, projected.Body.String())
	require.JSONEq(t, visible.Body.String(), projected.Body.String())
	q, args, err = dialect.Update("public.specific_asset_id_payload").Set(goqu.Record{"semantic_id_payload": goqu.Cast(goqu.V(`{"type":"ExternalReference","keys":[],"unqualified":"fixture"}`), "jsonb")}).Where(goqu.C("specific_asset_id").Eq(id)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(ctx, q, args...)
	require.NoError(t, err)
	blocked := resourceRepresentationRequest(ctx, guarded, "infoOnly", path, "")
	require.Equal(t, 503, blocked.Code, blocked.Body.String())
	require.Empty(t, blocked.Header().Get("ETag"))
	masked := resourceRepresentationRequest(ctx, guarded, "infoList", path, "")
	require.Equal(t, 200, masked.Code, masked.Body.String())
	require.NotContains(t, masked.Body.String(), "specificAssetIds")
}
