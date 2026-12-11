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
	"net/http"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

const typedFieldModel = "urn:fixture:submodel:typed-field"

func TestOrdinarySubmodelTypedElementFields(t *testing.T) {
	baseline, guarded := newFixture(t), newFixture(t)
	for _, f := range []*scopeFixture{baseline, guarded} {
		seedTypedElementFields(t, f)
	}
	issuer, issue := recorderTestIdentity(t)
	normal, protected := submodelProjectionEnvironments(t, baseline, guarded, issuer, typedElementPolicy(t))
	for _, mount := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(mount, func(t *testing.T) {
			binary := processBinary(t, mount)
			pair := rootProjectionPair{
				legacy:  environmentReadClient{base: startPolicyService(t, binary, normal), issue: issue},
				guarded: environmentReadClient{base: startPolicyService(t, binary, protected), issue: issue},
			}
			verifyTypedElementFields(t, pair)
		})
	}
}

func typedElementPolicy(t *testing.T) []byte {
	t.Helper()
	base := "/submodels/" + common.EncodeString(typedFieldModel) + "/submodel-elements"
	byField := func(actor, path, field, value string) map[string]any {
		rule := elementReadTestRule(actor, base+"/"+path)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals(field, value)}}
		return rule
	}
	return submodelProjectionPolicy(t, []map[string]any{
		byField("lexicalType", "items[0]", "$sme.items[0]#valueType", "xs:string"),
		byField("numericType", "items[0]", "$sme.items[0]#valueType", "xs:double"),
		byField("matchingKey", "items[1]", "$sme.items[1]#semanticId.keys[].value", "urn:typed:member"),
		byField("wrongIndex", "items[1]", "$sme.items[2]#semanticId.keys[].value", "urn:typed:member"),
		byField("ownerLanguage", "Names", "$sme#language", "de"),
		byField("wrongLanguage", "Names", "$sme#language", "fr"),
		byField("namedLanguage", "Names", "$sme.Names#language", "de"),
		byField("absentLanguage", "items[0]", "$sme.items[0]#language", "de"),
	})
}

func seedTypedElementFields(t *testing.T, f *scopeFixture) {
	t.Helper()
	key := map[string]any{"type": "ExternalReference", "keys": []any{map[string]any{"type": "GlobalReference", "value": "urn:typed:member"}}}
	item := func(value string) map[string]any {
		return map[string]any{"modelType": "Property", "valueType": "xs:string", "value": value}
	}
	first, second := item("untyped-by-content"), item("semantic-member")
	first["semanticId"] = key
	second["semanticId"] = key
	items := map[string]any{"modelType": "SubmodelElementList", "idShort": "items", "typeValueListElement": "Property",
		"valueTypeListElement": "xs:string", "value": []any{first, second}}
	names := map[string]any{"modelType": "MultiLanguageProperty", "idShort": "Names", "value": []any{
		map[string]any{"language": "de", "text": "Name"}, map[string]any{"language": "en", "text": "Display name"},
	}}
	storeWholeNamedSubmodel(t, f, typedFieldModel, "TypedField", []any{items, names})
}

func verifyTypedElementFields(t *testing.T, pair rootProjectionPair) {
	t.Helper()
	base := "/submodels/" + common.EncodeString(typedFieldModel) + "/submodel-elements"
	for _, test := range []struct{ actor, path, witness string }{
		{"lexicalType", "items[0]", "untyped-by-content"},
		{"matchingKey", "items[1]", "urn:typed:member"},
		{"ownerLanguage", "Names", "Display name"},
		{"namedLanguage", "Names", "Display name"},
	} {
		_, result := pair.get(t, test.actor, base+"/"+test.path)
		require.Contains(t, string(result.Body), test.witness)
	}
	for _, test := range []struct{ actor, path string }{
		{"numericType", "items[0]"}, {"wrongIndex", "items[1]"}, {"wrongLanguage", "Names"}, {"absentLanguage", "items[0]"},
	} {
		left := pair.legacy.request(t, test.actor, http.MethodGet, base+"/"+test.path, nil, "")
		right := pair.guarded.request(t, test.actor, http.MethodGet, base+"/"+test.path, nil, "")
		require.Equal(t, http.StatusNotFound, left.Status, string(left.Body))
		require.Equal(t, left.Status, right.Status, string(right.Body))
	}
}
