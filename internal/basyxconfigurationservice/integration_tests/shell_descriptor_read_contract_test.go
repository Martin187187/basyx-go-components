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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/stretchr/testify/require"
)

const shellPointID = "urn:fixture:aas-descriptor:AB"
const shellPointRoute = "/shell-descriptors/*"

var shellPointMasks = []struct{ actor, fragment string }{
	{"shellPointShort", "idShort"}, {"shellPointAssetKind", "assetKind"}, {"shellPointAssetType", "assetType"}, {"shellPointGlobal", "globalAssetId"},
	{"shellPointAdministration", "administration"}, {"shellPointName", "displayName"}, {"shellPointDescription", "description"}, {"shellPointExtensions", "extension"},
	{"shellPointEndpoints", "endpoints[]"}, {"shellPointAssets", "specificAssetIds[]"}, {"shellPointSubject", "specificAssetIds[].externalSubjectId"},
	{"shellPointKeys", "specificAssetIds[].externalSubjectId.keys[]"}, {"shellPointChildren", "submodelDescriptors[]"},
	{"shellPointChildShort", "submodelDescriptors[].idShort"}, {"shellPointChildEndpoints", "submodelDescriptors[].endpoints[]"},
	{"shellPointSemantic", "submodelDescriptors[].semanticId"}, {"shellPointSemanticKeys", "submodelDescriptors[].semanticId.keys[]"},
	{"shellPointSupplemental", "submodelDescriptors[].supplementalSemanticIds[]"}, {"shellPointSupplementalKeys", "submodelDescriptors[].supplementalSemanticIds[].keys[]"},
}

func insertShellDescriptorFixture(ctx context.Context, db *sql.DB, value model.AssetAdministrationShellDescriptor) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = descriptors.InsertAdministrationShellDescriptorTx(ctx, tx, value); err != nil {
		return err
	}
	return common.CommitTransaction(tx)
}

func storeShellDescriptorPoint(t *testing.T, f *scopeFixture) {
	t.Helper()
	var modelValue model.AssetAdministrationShellDescriptor
	require.NoError(t, modelValue.UnmarshalJSON([]byte(shellPointDocument)))
	err := insertShellDescriptorFixture(common.ContextWithConfig(t.Context(), &common.Config{}), f.db, modelValue)
	require.NoError(t, err)
}

func shellDescriptorPointRules() []map[string]any {
	rules := []map[string]any{elementReadTestRule("shellPointReader", shellPointRoute), elementReadTestRule("shellPointUnion", shellPointRoute, "$aasdesc#specificAssetIds[]")}
	for _, actor := range []string{"shellPointOverlap", "shellPointRestored"} {
		rules = append(rules, elementReadTestRule(actor, shellPointRoute, "$aasdesc#specificAssetIds[]"),
			elementReadTestRule(actor, shellPointRoute, "$aasdesc#specificAssetIds[].externalSubjectId"))
	}
	rules = append(rules, elementReadTestRule("shellPointRestored", shellPointRoute))
	rules = append(rules,
		elementReadTestRule("shellPointReverse", shellPointRoute, "$aasdesc#specificAssetIds[].externalSubjectId"),
		elementReadTestRule("shellPointReverse", shellPointRoute, "$aasdesc#specificAssetIds[]"),
		elementReadTestRule("shellPointNested", shellPointRoute, "$aasdesc#submodelDescriptors[]"),
		elementReadTestRule("shellPointNested", shellPointRoute, "$aasdesc#submodelDescriptors[].semanticId.keys[]"))
	for _, mask := range shellPointMasks {
		rules = append(rules, elementReadTestRule(mask.actor, shellPointRoute, "$aasdesc#"+mask.fragment))
	}
	for actor, name := range map[string]string{"shellPointLimited": "Full", "shellPointOther": "Thin", "shellPointUnion": "Full"} {
		item := elementReadTestRule(actor, shellPointRoute)
		item["FORMULA"] = map[string]any{"$and": []any{item["FORMULA"], queryFieldEquals("$aasdesc#idShort", name)}}
		rules = append(rules, item)
	}
	return rules
}

func readShellDescriptorFixture(ctx context.Context, t *testing.T, f *scopeFixture) (model.AssetAdministrationShellDescriptor, error) {
	t.Helper()
	tx, err := f.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.AssetAdministrationShellDescriptor{}, err
	}
	defer func() { _ = tx.Rollback() }()
	return descriptors.GetAssetAdministrationShellDescriptorByIDTx(ctx, tx, shellPointID)
}

func shellPointExpected(ctx context.Context, t *testing.T, f *scopeFixture, fragment string) []byte {
	t.Helper()
	dto, err := readShellDescriptorFixture(ctx, t, f)
	require.NoError(t, err)
	switch fragment {
	case "idShort":
		dto.IdShort = ""
	case "assetKind":
		dto.AssetKind = nil
	case "assetType":
		dto.AssetType = ""
	case "globalAssetId":
		dto.GlobalAssetId = ""
	case "administration":
		dto.Administration = nil
	case "displayName":
		dto.DisplayName = nil
	case "description":
		dto.Description = nil
	case "extension":
		dto.Extensions = nil
	case "endpoints[]":
		dto.Endpoints = nil
	case "specificAssetIds[]":
		dto.SpecificAssetIds = nil
	case "specificAssetIds[].externalSubjectId", "specificAssetIds[].externalSubjectId.keys[]":
		for _, asset := range dto.SpecificAssetIds {
			asset.SetExternalSubjectID(nil)
		}
	case "submodelDescriptors[]":
		dto.SubmodelDescriptors = nil
	default:
		for i := range dto.SubmodelDescriptors {
			maskShellPointChild(&dto.SubmodelDescriptors[i], fragment)
		}
	}
	raw, err := dto.ToJsonable()
	require.NoError(t, err)
	encoded, err := json.Marshal(raw)
	require.NoError(t, err)
	return encoded
}

func maskShellPointChild(child *model.SubmodelDescriptor, frag string) {
	switch frag {
	case "submodelDescriptors[].idShort":
		child.IdShort = ""
	case "submodelDescriptors[].endpoints[]":
		child.Endpoints = nil
	case "submodelDescriptors[].semanticId", "submodelDescriptors[].semanticId.keys[]":
		child.SemanticId = nil
	case "submodelDescriptors[].supplementalSemanticIds[]", "submodelDescriptors[].supplementalSemanticIds[].keys[]":
		child.SupplementalSemanticId = nil
	}
}

func verifyShellDescriptorPoints(t *testing.T, f *scopeFixture, dtr environmentReadClient, ordinary ...environmentReadClient) {
	t.Helper()
	path := "/shell-descriptors/" + common.EncodeString(shellPointID)
	cases := append([]struct{ actor, fragment string }{
		{"shellPointReader", ""}, {"shellPointLimited", ""}, {"shellPointUnion", ""}, {"shellPointRestored", ""},
		{"shellPointOverlap", "specificAssetIds[].externalSubjectId"}, {"shellPointReverse", "specificAssetIds[].externalSubjectId"},
		{"shellPointNested", "submodelDescriptors[].semanticId.keys[]"},
	}, shellPointMasks...)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	for _, tc := range cases {
		normal := shellPointExpected(ctx, t, f, tc.fragment)
		for _, client := range ordinary {
			verifyShellPointResponse(t, client, tc.actor, path, normal)
		}
		verifyShellPointResponse(t, dtr, tc.actor, path, shellPointExpected(descriptors.WithIncludeAASDescriptorCreatedAt(ctx), t, f, tc.fragment))
	}
	for _, client := range append(ordinary, dtr) {
		verifyShellPointOverlapValidator(t, client, path)
		for _, id := range []string{shellPointID, "urn:fixture:absent"} {
			missing := client.request(t, "shellPointOther", http.MethodGet, "/shell-descriptors/"+common.EncodeString(id), nil, "*")
			require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
			require.Empty(t, missing.Header.Get("ETag"))
		}
	}
}

func verifyShellPointOverlapValidator(t *testing.T, client environmentReadClient, path string) {
	t.Helper()
	full := client.request(t, "shellPointRestored", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, full.Status)
	fullTag := full.Header.Get("ETag")
	require.NotEmpty(t, fullTag)
	narrow := client.request(t, "shellPointSubject", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, narrow.Status)
	narrowTag := narrow.Header.Get("ETag")
	require.NotEmpty(t, narrowTag)
	require.NotEqual(t, fullTag, narrowTag)
	overlap := client.request(t, "shellPointOverlap", http.MethodGet, path, nil, fullTag)
	require.Equal(t, http.StatusOK, overlap.Status, string(overlap.Body))
	require.Equal(t, narrow.Body, overlap.Body)
	require.Equal(t, narrowTag, overlap.Header.Get("ETag"))
}

func verifyShellPointResponse(t *testing.T, client environmentReadClient, actor, path string, want []byte) {
	t.Helper()
	resp := client.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, resp.Status, string(resp.Body))
	require.JSONEq(t, string(want), string(resp.Body))
	tag := resp.Header.Get("ETag")
	require.NotEmpty(t, tag)
	match := client.request(t, actor, http.MethodGet, path, nil, tag)
	require.Equal(t, http.StatusNotModified, match.Status)
	require.Empty(t, match.Body)
	require.Equal(t, tag, match.Header.Get("ETag"))
}

func verifyShellPointBinding(t *testing.T, f *scopeFixture, hexKey string) {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	require.NoError(t, err)
	role := f.service(t, f.protected, "alpha")
	path := "/shell-descriptors/" + common.EncodeString(shellPointID)
	for _, tc := range []struct {
		path, id, actor string
		created, found  bool
	}{
		{path, shellPointID, "shellPointKeys", false, true},
		{path, shellPointID, "shellPointKeys", true, true},
		{path, shellPointID, "shellPointOverlap", false, true},
		{"/submodel-descriptors/" + common.EncodeString(shellPointID), shellPointID, "shellPointKeys", false, false},
		{path, shellPointID + "-other", "shellPointKeys", false, false},
	} {
		tx, err := role.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		req := map[string]any{"scope": "alpha", "method": "GET", "path": tc.path, "identifier": tc.id, "elementPath": "", "claims": map[string]string{"sub": tc.actor}, "subjectKeys": []string{}}
		if tc.created {
			req["descriptorCreatedAt"] = true
		}
		bindReadTestEnvelope(t, tx, key, req)
		var raw []byte
		query, args, err := dialect.From(goqu.Func("basyx_enforcement.read_shell_descriptor")).Select("document").ToSQL()
		require.NoError(t, err)
		err = tx.QueryRowContext(t.Context(), query, args...).Scan(&raw)
		if !tc.found {
			require.ErrorIs(t, err, sql.ErrNoRows)
		} else {
			require.NoError(t, err)
			require.NotContains(t, string(raw), "urn:fixture:manufacturer")
			require.NotContains(t, string(raw), "externalSubjectId")
			require.Contains(t, string(raw), "urn:fixture:sem")
			var fields map[string]any
			require.NoError(t, json.Unmarshal(raw, &fields))
			_, hasDate := fields["createdAt"]
			require.Equal(t, tc.created, hasDate)
		}
		require.NoError(t, tx.Rollback())
	}
}

const shellPointDocument = `{
  "administration": {
    "creator": {"keys": [{"type": "GlobalReference", "value": "urn:fixture:creator"}], "type": "ExternalReference"},
    "revision": "2",
    "version": "1"
  },
  "assetKind": "Instance",
  "assetType": "Motor",
  "description": [{"language": "en", "text": "fixture description"}],
  "displayName": [{"language": "en", "text": "fixture label"}],
  "endpoints": [
    {
      "interface": "AAS-3.0",
      "protocolInformation": {
        "endpointProtocol": "HTTPS",
        "endpointProtocolVersion": ["1.1", "2.0"],
        "href": "https://example.test/AAS-3.0",
        "securityAttributes": [{"key": "key", "type": "NONE", "value": "x"}],
        "subprotocol": "test",
        "subprotocolBody": "fixture",
        "subprotocolBodyEncoding": "plain"
      }
    },
    {
      "interface": "AASX-3.0",
      "protocolInformation": {
        "endpointProtocol": "HTTPS",
        "endpointProtocolVersion": ["1.1", "2.0"],
        "href": "https://example.test/AASX-3.0",
        "securityAttributes": [{"key": "key", "type": "NONE", "value": "x"}],
        "subprotocol": "test",
        "subprotocolBody": "fixture",
        "subprotocolBodyEncoding": "plain"
      }
    }
  ],
  "extensions": [{"name": "cfg", "value": "v", "valueType": "xs:string"}],
  "globalAssetId": "urn:fixture:asset",
  "id": "urn:fixture:aas-descriptor:AB",
  "idShort": "Full",
  "specificAssetIds": [
    {
      "externalSubjectId": {"keys": [{"type": "GlobalReference", "value": "urn:fixture:manufacturer"}], "type": "ExternalReference"},
      "name": "part",
      "semanticId": {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sem"}], "type": "ExternalReference"},
      "supplementalSemanticIds": [
        {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sa-2"}], "type": "ExternalReference"},
        {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sa-1"}], "type": "ExternalReference"}
      ],
      "value": "P1"
    },
    {
      "externalSubjectId": {"keys": [{"type": "GlobalReference", "value": "urn:fixture:customer"}], "type": "ExternalReference"},
      "name": "other",
      "value": "P2"
    }
  ],
  "submodelDescriptors": [
    {
      "administration": {"revision": "3", "version": "2"},
      "description": [{"language": "en", "text": "embedded description"}],
      "endpoints": [
        {
          "interface": "SUBMODEL-3.0",
          "protocolInformation": {
            "endpointProtocol": "HTTPS",
            "endpointProtocolVersion": ["1.1", "2.0"],
            "href": "https://example.test/SUBMODEL-3.0",
            "securityAttributes": [{"key": "key", "type": "NONE", "value": "x"}],
            "subprotocol": "test",
            "subprotocolBody": "fixture",
            "subprotocolBodyEncoding": "plain"
          }
        }
      ],
      "extensions": [{"name": "child", "value": "nested", "valueType": "xs:string"}],
      "id": "urn:fixture:submodel:shared",
      "idShort": "Embedded",
      "semanticId": {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sm-sem"}], "type": "ExternalReference"},
      "supplementalSemanticIds": [
        {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sm-b"}], "type": "ExternalReference"},
        {"keys": [{"type": "GlobalReference", "value": "urn:fixture:sm-a"}], "type": "ExternalReference"}
      ]
    },
    {
      "endpoints": [
        {
          "interface": "FULL",
          "protocolInformation": {
            "endpointProtocol": "HTTPS",
            "endpointProtocolVersion": ["1.1", "2.0"],
            "href": "https://example.test/FULL",
            "securityAttributes": [{"key": "key", "type": "NONE", "value": "x"}],
            "subprotocol": "test",
            "subprotocolBody": "fixture",
            "subprotocolBodyEncoding": "plain"
          }
        }
      ],
      "id": "urn:fixture:submodel:other",
      "idShort": "Later"
    }
  ]
}`
