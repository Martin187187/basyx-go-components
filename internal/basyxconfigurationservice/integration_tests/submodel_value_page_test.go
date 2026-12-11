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
	"fmt"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
	"testing"
)

const valuePageRoute = "/submodels/$value"

func verifySubmodelValuePages(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	const prefix = valuePageRoute + "?idShort=FullPage&limit=1"
	for _, c := range clients {
		page := fetchCollectionPage(t, c, "values", prefix)
		require.Equal(t, map[string]any{"cursor": common.EncodeString("urn:full:page:02")}, page.Metadata)
		require.Len(t, page.Result, 1)
		want := map[string]any{"Group": map[string]any{"Child": "nested"}}
		for i := 1; i < 100; i++ {
			want[fmt.Sprintf("P%03d", i)] = "visible"
		}
		require.Equal(t, want, page.Result[0])
		want["Group"] = map[string]any{}
		require.Equal(t, []map[string]any{want}, fetchCollectionPage(t, c, "values", prefix+"&level=core").Result)
		require.Equal(t, []map[string]any{{}}, fetchCollectionPage(t, c, "valuesMasked", prefix).Result)
		require.Equal(t, []map[string]any{{"Group": map[string]any{}}}, fetchCollectionPage(t, c, "valuesMasked", prefix+"&level=core").Result)
		require.Empty(t, fetchCollectionPage(t, c, "valuesNameHidden", prefix).Result)
		next := fetchCollectionPage(t, c, "values", prefix+"&cursor="+common.EncodeString("urn:full:page:02"))
		require.Equal(t, []map[string]any{{}}, next.Result)
		require.Equal(t, common.EncodeString("urn:full:page:03"), next.Metadata["cursor"])
		verifyMixedValuePage(t, c)
		verifyRangeListValues(t, c)
		verifyValuePageCodecs(t, c)
	}
}

func verifyRangeListValues(t *testing.T, client environmentReadClient) {
	t.Helper()
	const path = valuePageRoute + "?idShort=RangeMembers"
	intervals := []any{map[string]any{"min": float64(500), "max": float64(3000)}, map[string]any{}, map[string]any{"min": float64(0)}, map[string]any{"max": float64(0)}}
	require.Equal(t, []map[string]any{{"Intervals": intervals}}, fetchCollectionPage(t, client, "values", path).Result)
	require.Equal(t, []map[string]any{{}}, fetchCollectionPage(t, client, "valuesMasked", path).Result)
	require.Equal(t, []map[string]any{{"Intervals": []any{}}}, fetchCollectionPage(t, client, "values", path+"&level=core").Result)
}

func verifyValuePageCodecs(t *testing.T, client environmentReadClient) {
	t.Helper()
	const path = valuePageRoute + "?idShort=ValueCodecs&extent=withBlobValue"
	doc := fetchCollectionPage(t, client, "values", path)
	require.Len(t, doc.Result, 1)
	want := map[string]any{"False": false, "Zero": float64(0), "EmptyString": "", "Quoted": `<&"Wärme">`}
	for name, encoded := range map[string]string{"Raw": "AP8=", "Encoded": "AQID", "URLSafe": "+/8=", "Padded": "Zg==", "ZeroBytes": ""} {
		value := map[string]any{"contentType": "application/octet-stream"}
		if encoded != "" {
			value["value"] = encoded
		}
		want[name] = value
	}
	require.Equal(t, want, doc.Result[0])
}
func verifyMixedValuePage(t *testing.T, c environmentReadClient) {
	t.Helper()
	const path = valuePageRoute + "?idShort=FullMixed&extent=withBlobValue"
	masked := map[string]any{
		"File":     map[string]any{"contentType": "text/plain"},
		"Blob":     map[string]any{"contentType": "application/octet-stream"},
		"Range":    map[string]any{"min": float64(1), "max": float64(7)},
		"RangeMin": map[string]any{"min": float64(0)}, "RangeMax": map[string]any{"max": float64(0)},
	}
	require.Equal(t, []map[string]any{masked}, fetchCollectionPage(t, c, "valuesMasked", path).Result)
	masked["File"].(map[string]any)["value"] = "/files/readme.txt"
	masked["Blob"].(map[string]any)["value"] = "AQID"
	masked["Languages"] = []any{map[string]any{"de": "Wärme"}, map[string]any{"en": "Temperature"}}
	masked["Reference"] = map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": "urn:fixture:temperature"}}}
	require.Equal(t, []map[string]any{masked}, fetchCollectionPage(t, c, "values", path).Result)
}
