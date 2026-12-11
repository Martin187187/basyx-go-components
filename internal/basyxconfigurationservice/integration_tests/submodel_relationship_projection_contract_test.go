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
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const relationshipProjectionModel = "urn:fixture:submodel:relationship-projection"

func TestOrdinarySubmodelRelationshipProjection(t *testing.T) {
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		storeWholeNamedSubmodel(t, f, relationshipProjectionModel, "Relationships", relationshipProjectionElements())
	}
	issuer, issue := recorderTestIdentity(t)
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, relationshipProjectionPolicy(t))
	for _, mount := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(mount, func(t *testing.T) {
			binary := processBinary(t, mount)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifyRelationshipPoints(t, pair)
			verifyRelationshipForests(t, pair)
		})
	}
}

func relationshipProjectionElements() []any {
	ref := func(key string) map[string]any {
		return map[string]any{"type": "ModelReference", "keys": []any{map[string]any{"type": "Submodel", "value": key}}}
	}
	relationship := map[string]any{"modelType": "RelationshipElement", "idShort": "Relationship",
		"first": ref("urn:reference:point:first"), "second": ref("urn:reference:point:second")}
	annotated := map[string]any{"modelType": "AnnotatedRelationshipElement", "idShort": "Annotated",
		"first": ref("urn:reference:annotated:first"), "second": ref("urn:reference:annotated:second"),
		"annotations": []any{wholeNamedProperty("FirstAnnotation", "annotation-first"),
			wholeNamedProperty("SecondAnnotation", "annotation-second")}}
	nested := map[string]any{"modelType": "SubmodelElementCollection", "idShort": "Collection", "value": []any{relationship}}
	return []any{annotated, nested}
}

func relationshipProjectionPolicy(t *testing.T) []byte {
	t.Helper()
	target := "/submodels/" + common.EncodeString(relationshipProjectionModel)
	elements := target + "/submodel-elements"
	objects := []map[string]string{{"ROUTE": "/submodels"}, {"ROUTE": target}, {"ROUTE": elements},
		{"ROUTE": elements + "/Annotated"}, {"ROUTE": elements + "/Collection"}, {"ROUTE": elements + "/Collection.Relationship"}}
	masked := elementReadTestRule("masked", target, "$sme.Annotated#value", "$sme.Annotated.FirstAnnotation#value")
	full := elementReadTestRule("full", target)
	for _, rule := range []map[string]any{masked, full} {
		rule["OBJECTS"] = objects
	}
	scoped := elementReadTestRule("referable", elements+"/Collection.Relationship")
	scoped["OBJECTS"] = []map[string]string{{"REFERABLE": `$sme("` + relationshipProjectionModel + `").Collection.Relationship`}}
	return submodelProjectionPolicy(t, []map[string]any{masked, full, scoped})
}

func verifyRelationshipPoints(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	target := "/submodels/" + common.EncodeString(relationshipProjectionModel) + "/submodel-elements"
	for _, actor := range []string{"full", "masked", "referable"} {
		_, result := pair.get(t, actor, target+"/Collection.Relationship")
		require.Contains(t, string(result.Body), "urn:reference:point:first")
		require.Contains(t, string(result.Body), "urn:reference:point:second")
	}
	for _, actor := range []string{"full", "masked"} {
		_, result := pair.get(t, actor, target+"/Annotated")
		var annotated map[string]any
		require.NoError(t, json.Unmarshal(result.Body, &annotated))
		require.Contains(t, annotated, "first")
		require.Contains(t, annotated, "second")
		annotations := annotated["annotations"].([]any)
		require.Len(t, annotations, 2)
		first, second := annotations[0].(map[string]any), annotations[1].(map[string]any)
		require.Equal(t, "FirstAnnotation", first["idShort"])
		require.Equal(t, "SecondAnnotation", second["idShort"])
		require.Equal(t, "annotation-second", second["value"])
		if actor == "masked" {
			require.NotContains(t, first, "value")
		} else {
			require.Equal(t, "annotation-first", first["value"])
		}
	}
}

func verifyRelationshipForests(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	target := "/submodels/" + common.EncodeString(relationshipProjectionModel)
	for _, path := range []string{target, target + "/submodel-elements", "/submodels"} {
		_, result := pair.get(t, "full", path)
		for _, text := range []string{"urn:reference:point:first", "urn:reference:annotated:first", "annotation-first", "annotation-second"} {
			require.Contains(t, string(result.Body), text)
		}
	}
	_, masked := pair.get(t, "masked", target)
	require.Contains(t, string(masked.Body), "urn:reference:annotated:first")
	require.Contains(t, string(masked.Body), "annotation-second")
	require.NotContains(t, string(masked.Body), "annotation-first")
}
