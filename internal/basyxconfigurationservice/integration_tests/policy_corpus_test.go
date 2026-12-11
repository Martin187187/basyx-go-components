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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func deploymentPolicyFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, dir := range []string{"cmd", "examples", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if strings.HasPrefix(entry.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Name() == "access-rules.json" || entry.Name() == "access_rules.json" {
				files = append(files, path)
			}
			return nil
		})
		require.NoError(t, err)
	}
	return files
}

type deploymentPolicySource struct {
	SHA256            string `json:"sha256"`
	ArchivedSource    string `json:"archivedSource"`
	CurrentSHA256     string `json:"currentSHA256"`
	RequireActivation bool   `json:"requireActivation"`
}

type deploymentPolicyInput struct {
	label             string
	content           []byte
	requireActivation bool
}

func readDeploymentPolicyInputs(t *testing.T) []deploymentPolicyInput {
	t.Helper()
	var baseline struct {
		Revision        string                            `json:"revision"`
		CurrentRevision string                            `json:"currentRevision"`
		Policies        map[string]deploymentPolicySource `json:"policies"`
	}
	manifest, err := os.ReadFile("testdata/policy_corpus.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(manifest, &baseline))
	require.Len(t, baseline.Policies, 38)
	files := deploymentPolicyFiles(t, "../../..")
	inputs := make([]deploymentPolicyInput, 0, len(files))
	verified := make(map[string]bool, len(baseline.Policies))
	for _, file := range files {
		relative, err := filepath.Rel("../../..", file)
		require.NoError(t, err)
		label := filepath.ToSlash(relative)
		content, err := os.ReadFile(file) // #nosec G304 -- Enumerated checked-in policy files below the three fixed project directories.
		require.NoError(t, err)
		pin, exists := baseline.Policies[label]
		if exists {
			if pin.ArchivedSource != "" {
				requirePolicyDigest(t, content, pin.CurrentSHA256, label, baseline.CurrentRevision)
				inputs = append(inputs, deploymentPolicyInput{label + "@current", content, pin.RequireActivation})
				content, err = os.ReadFile(filepath.Join("testdata", pin.ArchivedSource))
				require.NoError(t, err)
			}
			requirePolicyDigest(t, content, pin.SHA256, label, baseline.Revision)
			verified[label] = true
		}
		inputs = append(inputs, deploymentPolicyInput{label, content, pin.RequireActivation})
	}
	for label := range baseline.Policies {
		require.True(t, verified[label], "policy %s is missing from baseline %s", label, baseline.Revision)
	}
	return inputs
}

func requirePolicyDigest(t *testing.T, data []byte, expected, label, revision string) {
	t.Helper()
	checksum := sha256.Sum256(data)
	require.Equal(t, expected, hex.EncodeToString(checksum[:]), "policy %s differs from baseline %s", label, revision)
}

func TestDeploymentPolicyCorpusSources(t *testing.T) {
	inputs := readDeploymentPolicyInputs(t)
	var current int
	for _, input := range inputs {
		if strings.HasSuffix(input.label, "@current") {
			current++
		}
	}
	require.Equal(t, 3, current)
}

func TestDeploymentPolicyCorpusExcludesGeneratedHiddenDirectories(t *testing.T) {
	root := t.TempDir()
	published := filepath.Join(root, "examples", "deployment", "access_rules.json")
	generated := filepath.Join(root, "internal", "dppapiservice", ".dpp-security-env-test", "access-rules.json")
	require.NoError(t, os.Mkdir(filepath.Join(root, "cmd"), 0o700))
	for _, path := range []string{published, generated} {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	}
	require.Equal(t, []string{published}, deploymentPolicyFiles(t, root))
}

func TestDeploymentPolicyCorpusPublication(t *testing.T) {
	inputs := readDeploymentPolicyInputs(t)
	f := newMigrationFixture(t, true)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	f.installSigningKey(t, f.protected)
	require.NoError(t, f.migrate(t, scopes...))
	control := f.service(t, f.alpha, "alpha")
	routes := chi.NewRouter()
	publisher, err := abacpolicy.NewRepository(control, "alpha", routes, "")
	require.NoError(t, err)
	activeRevision := dialect.From("abac_policy_versions").
		Select(goqu.Func("coalesce", goqu.MAX("version_id"), 0)).
		Where(goqu.C("service_scope").Eq("alpha"), goqu.C("status").Eq("active"))
	var expectedActive int64
	require.NoError(t, readRow(t, control, activeRevision, &expectedActive))
	for _, input := range inputs {
		t.Run(input.label, func(t *testing.T) {
			_, err := auth.MaterializeABACPolicy(input.content, routes, "")
			require.NoError(t, err, "shared publisher rejected %s", input.label)
			draft, err := publisher.ImportPolicy(t.Context(), input.content, "corpus")
			require.NoError(t, err)
			var failure *string
			query := dialect.Select(goqu.Func("basyx_enforcement.check_staged_policy", "alpha", draft.VersionID))
			require.NoError(t, readRow(t, control, query, &failure))
			_, activation := publisher.ActivatePolicy(t.Context(), draft.VersionID)
			var observedActive int64
			require.NoError(t, readRow(t, control, activeRevision, &observedActive))
			if failure == nil {
				require.NoError(t, activation)
				require.Equal(t, draft.VersionID, observedActive)
				expectedActive = observedActive
				t.Logf("corpus admitted %s", input.label)
				return
			}
			require.False(t, input.requireActivation, "previously admitted policy: %s", *failure)
			require.Contains(t, *failure, "ENFORCEMENT-POLICY-")
			require.Error(t, activation)
			require.Equal(t, expectedActive, observedActive, "failed activation changed the active revision")
			t.Logf("corpus candidate deferred %s: %s", input.label, *failure)
		})
	}
}

func TestShippedSubmodelPolicyMatchesDatabaseRead(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	raw, err := os.ReadFile("../../../cmd/submodelrepositoryservice/config/access_rules/access-rules.json")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "shipped-config")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	check := func(status int) {
		t.Helper()
		left := collectionResponse(ctx, t, legacy, "reader", "C.First")
		right := collectionResponse(ctx, t, guarded, "reader", "C.First")
		require.Equal(t, status, left.Code, left.Body.String())
		require.Equal(t, left.Code, right.Code, right.Body.String())
		if status == http.StatusOK {
			requireHTTPBodyParity(t, left, right)
		}
	}
	check(http.StatusNotFound)
	change, args, err := dialect.Update("submodel_element_semantic_id_reference_key").Set(goqu.Record{"value": "http://acplt.org/RelationshipElements/ExampleRelationshipElement"}).Where(goqu.C("value").Eq("urn:scope:test:collection")).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), change, args...)
	require.NoError(t, err)
	check(http.StatusOK)
}

func TestPublishedRouteWildcardsConsumeWholeCanonicalUnits(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		pattern, path string
		matches       bool
	}{
		{"/submodels/*/submodel-elements/*", "/submodels/abc/submodel-elements/Pressure", true},
		{"submodels/a[1]*/x+/", "/submodels/a[1]/p%2Fq/x+", true},
		{"submodels/a[1]*/x+", "/submodels/a1/p%2Fq/x+", false},
		{"/*2F", "/p%2F", false}, {"/*25", "/p%25", false}, {"/p*%2f", "/p%2F", true},
		{"/submodels/*", "/submodels", false}, {"/", "/", true},
	} {
		q := dialect.Select(goqu.Func("basyx_enforcement.route_applies", goqu.Func("basyx_enforcement.compile_route", tc.pattern), tc.path))
		var actual bool
		require.NoError(t, readRow(t, f.db, q, &actual))
		require.Equal(t, tc.matches, actual, "%s vs %s", tc.pattern, tc.path)
	}
}

func TestScopedClaimPathPolicy(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	raw := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIMPATH":"/nested/present"}]},"OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$contains":[{"$attribute":{"CLAIMPATH":"/nested/a~1b/0/~0roles"}},{"$strVal":"reader"}]}}]}}`)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "claims-test")
	require.NoError(t, err)
	path := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C.First"
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		name    string
		roles   any
		present bool
		status  int
		result  *bool
	}{
		{"exact member and null existence claim", []string{"editor", "reader"}, true, http.StatusOK, new(true)},
		{"substring", []string{"readers"}, true, http.StatusForbidden, new(false)},
		{"empty", []string{}, true, http.StatusForbidden, new(false)},
		{"mixed", []any{"reader", 3}, true, http.StatusForbidden, nil},
		{"scalar", "reader", true, http.StatusForbidden, nil},
		{"null value", nil, true, http.StatusForbidden, nil},
		{"missing required claim", []string{"reader"}, false, http.StatusForbidden, new(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nested := map[string]any{"a/b": []any{map[string]any{"~roles": tc.roles}}}
			if tc.present {
				nested["present"] = nil
			}
			claims := auth.Claims{"sub": "reader", "nested": nested}
			claimJSON, err := json.Marshal(claims)
			require.NoError(t, err)
			formula := `{"$contains":[{"$attribute":{"CLAIMPATH":"/nested/a~1b/0/~0roles"}},{"$strVal":"reader"}]}`
			dbResult := dialect.Select(goqu.Func("basyx_enforcement.policy_expression", formula, string(claimJSON), "{}"))
			var actual *bool
			require.NoError(t, readRow(t, f.db, dbResult, &actual))
			require.Equal(t, tc.result, actual)
			assertClaimReadParity(ctx, t, path, claims, tc.status, legacy, guarded)
		})
	}
}

func assertClaimReadParity(ctx context.Context, t *testing.T, path string, claims auth.Claims, status int, legacy, guarded http.Handler) {
	t.Helper()
	request := httptest.NewRequestWithContext(context.WithValue(ctx, auth.ClaimsKey, claims), http.MethodGet, path, nil)
	left, right := httptest.NewRecorder(), httptest.NewRecorder()
	legacy.ServeHTTP(left, request.Clone(request.Context()))
	guarded.ServeHTTP(right, request)
	require.Equal(t, status, left.Code, left.Body.String())
	require.Equal(t, left.Code, right.Code, right.Body.String())
	requireHTTPBodyParity(t, left, right)
}

func TestRootSemanticKeySelectionUsesTheOwningSubmodel(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "root_semantic_keys"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	raw := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"wanted"}]},"OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"wanted"}},{"$field":"$sm#semanticId.keys[].value"}]}}]}}`)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "root-semantic")
	require.NoError(t, err)
	path := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C.First"
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		wanted string
		status int
	}{{"urn:test:root-semantic", http.StatusOK}, {"urn:scope:test:collection", http.StatusNotFound}, {"missing", http.StatusNotFound}} {
		assertClaimReadParity(ctx, t, path, auth.Claims{"sub": "reader", "wanted": tc.wanted}, tc.status, legacy, guarded)
	}
}

func TestSupplementalKeysSelectOnlyTheirOwningSubmodel(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"collection_data", "root_semantic_keys", "supplemental_semantic_keys"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, name))
	}
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	raw := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"wanted"}]},"OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":{"$eq":[{"$field":"$sm#supplementalSemanticIds[].keys[].value"},{"$attribute":{"CLAIM":"wanted"}}]}}]}}`)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "supplemental-semantics")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, path := range []string{"/$reference", "/submodel-elements/C.First"} {
		for _, tc := range []struct {
			value  string
			status int
		}{
			{"urn:test:supplemental:0:1", http.StatusOK}, {"urn:test:supplemental:1:0", http.StatusOK},
			{"urn:test:root-semantic", http.StatusNotFound}, {"urn:scope:test:collection", http.StatusNotFound}, {"urn:test:different-root", http.StatusNotFound},
		} {
			assertClaimReadParity(ctx, t, "/submodels/"+common.EncodeString(collectionIdentifier)+path, auth.Claims{"sub": "reader", "wanted": tc.value}, tc.status, legacy, guarded)
		}
	}
}

func TestResourceFreeDecisionCannotProveAbsenceOfAKey(t *testing.T) {
	f := newFixture(t)
	for _, field := range []string{"$sm#semanticId.keys[].value", "$sm#supplementalSemanticIds[].keys[].value", "$sme#semanticId.keys[].value", "$sme.Reading#value", shellDescriptorSubjectField} {
		formula, err := json.Marshal(map[string]any{"$not": map[string]any{"$eq": []map[string]string{{"$field": field}, {"$strVal": "absent"}}}})
		require.NoError(t, err)
		var decision *bool
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("basyx_enforcement.policy_expression", string(formula), "{}", "{}")), &decision))
		require.Nil(t, decision, field)
	}
}

func TestNumericClaimPolicyPreservesJSONTypesAndPrecision(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "collection_data"))
	cfg, publisher, legacy, guarded := guardedReadFixture(t, f)
	const formula = `{"$ge":[{"$numCast":{"$attribute":{"CLAIM":"clear"}}},{"$numVal":10}]}`
	raw := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"clear"}]},"OBJECTS":[{"ROUTE":"/submodels/*"}],"FORMULA":` + formula + `}]}}`)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "clearance-test")
	require.NoError(t, err)
	path := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C.First"
	ctx := common.ContextWithConfig(t.Context(), cfg)
	for _, tc := range []struct {
		name   string
		claims string
		result *bool
	}{
		{"inclusive", `{"clear":10}`, new(true)}, {"small decimal", `{"clear":9.99}`, new(false)},
		{"large safe", `{"clear":9007199254740991}`, new(true)}, {"unsafe integer", `{"clear":9007199254740993}`, nil},
		{"overflow", `{"clear":1e400}`, nil}, {"subnormal", `{"clear":5e-324}`, new(false)},
		{"underflow", `{"clear":1e-500}`, new(false)}, {"string", `{"clear":"20"}`, nil},
		{"boolean", `{"clear":true}`, nil}, {"array", `{"clear":[30]}`, nil}, {"missing", `{}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var claims auth.Claims
			decoder := json.NewDecoder(strings.NewReader(tc.claims))
			decoder.UseNumber()
			require.NoError(t, decoder.Decode(&claims))
			claims["sub"] = "reader"
			status := http.StatusForbidden
			if tc.result != nil && *tc.result {
				status = http.StatusOK
			}
			assertClaimReadParity(ctx, t, path, claims, status, legacy, guarded)
			var actual *bool
			q := dialect.Select(goqu.Func("basyx_enforcement.policy_expression", formula, tc.claims, "{}"))
			require.NoError(t, readRow(t, f.db, q, &actual))
			require.Equal(t, tc.result, actual)
		})
	}
}
