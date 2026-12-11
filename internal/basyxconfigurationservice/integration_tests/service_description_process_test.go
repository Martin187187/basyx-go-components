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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type descriptionProcess struct {
	name            string
	client          environmentReadClient
	requiredProfile string
}

func verifyPackageDescriptions(t *testing.T, env []string, issue func(string, string, time.Time) string) []descriptionProcess {
	t.Helper()
	const profile = "https://admin-shell.io/aas/API/3/2/AasxFileServerServiceSpecification/"
	var clients []descriptionProcess
	binary := processBinary(t, "aasxfileserverservice")
	for poolSize := 1; poolSize <= 2; poolSize++ {
		limits := []string{"POSTGRES_MAXOPENCONNECTIONS=" + strconv.Itoa(poolSize), "POSTGRES_MAXIDLECONNECTIONS=1"}
		client := environmentReadClient{base: startPolicyService(t, binary, slices.Concat(env, limits)), issue: issue}
		result := client.request(t, "descriptionReader", http.MethodGet, "/description", nil, "")
		want := []string{profile + "SSP-001"}
		if poolSize > 1 {
			want = append(want, profile+"SSP-002")
		}
		want = append(want, common.ReBACServiceProfile)
		var doc struct {
			Profiles []string `json:"profiles"`
		}
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		require.NoError(t, json.Unmarshal(result.Body, &doc))
		require.Equal(t, want, doc.Profiles)
		clients = append(clients, descriptionProcess{"AASX pool " + strconv.Itoa(poolSize), client, "/AasxFileServerServiceSpecification/SSP-001"})
	}
	return clients
}

func descriptionRules() []map[string]any {
	const route = "/description"
	rules := []map[string]any{
		elementReadTestRule("descriptionReader", route),
		elementReadTestRule("descriptionMixed", route),
		elementReadTestRule("descriptionFieldMasked", route, "$sme#value"),
	}
	for _, actor := range []string{"descriptionMixed", "descriptionData"} {
		rule := elementReadTestRule(actor, route)
		rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"], queryFieldEquals("$sm#idShort", "Absent")}}
		rules = append(rules, rule)
	}
	rule := elementReadTestRule("descriptionMember", route)
	rule["FORMULA"] = map[string]any{"$and": []any{rule["FORMULA"],
		map[string]any{"$contains": []any{map[string]any{"$attribute": map[string]string{"CLAIMPATH": "/groups"}}, map[string]string{"$strVal": "operators"}}},
		queryFieldEquals("$sm#idShort", "Absent")}}
	rules = append(rules, rule)
	return rules
}

func verifyDescriptionReads(t *testing.T, clients []descriptionProcess) {
	t.Helper()
	for _, p := range clients {
		t.Run("description/"+p.name, func(t *testing.T) {
			got := p.client.request(t, "descriptionReader", http.MethodGet, "/description", nil, "")
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
			var doc struct {
				Profiles []string `json:"profiles"`
			}
			require.NoError(t, json.Unmarshal(got.Body, &doc))
			var found bool
			for _, profile := range doc.Profiles {
				found = found || strings.HasSuffix(profile, p.requiredProfile)
			}
			require.True(t, found, "%v", doc.Profiles)
			require.Empty(t, got.Header.Get("ETag"))
			for _, actor := range []string{"descriptionMixed", "descriptionFieldMasked", "descriptionData"} {
				visible := p.client.request(t, actor, http.MethodGet, "/description", nil, "*")
				require.Equal(t, http.StatusOK, visible.Status, string(visible.Body))
				require.JSONEq(t, string(got.Body), string(visible.Body))
			}
			denied := p.client.request(t, "descriptionStranger", http.MethodGet, "/description", nil, "*")
			require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
			require.NotContains(t, string(denied.Body), "profiles")
			anonymous := testenv.DoHTTP(t, http.MethodGet, p.client.base+"/description", nil, nil)
			require.Equal(t, http.StatusForbidden, anonymous.Status, string(anonymous.Body))
		})
	}
}

func verifyDescriptionRotation(t *testing.T, publisher *abacpolicy.Repository, clients []descriptionProcess) {
	t.Helper()
	for _, p := range clients {
		revoked := p.client.request(t, "descriptionReader", http.MethodGet, "/description", nil, "")
		require.Equal(t, http.StatusForbidden, revoked.Status, string(revoked.Body))
	}
	raw := []byte(`{"AllAccessPermissionRules":{"rules":[{"ACL":{"RIGHTS":["READ"],"ACCESS":"ALLOW","ATTRIBUTES":[{"GLOBAL":"ANONYMOUS"}]},"OBJECTS":[{"ROUTE":"/description"}],"FORMULA":{"$boolean":true}}]}}`)
	_, err := publisher.ImportPolicyAndActivate(t.Context(), raw, "description-anonymous")
	require.NoError(t, err)
	for _, p := range clients {
		require.Eventually(t, func() bool {
			anonymous := testenv.DoHTTP(t, http.MethodGet, p.client.base+"/description", nil, nil)
			return anonymous.Status == http.StatusOK && strings.Contains(string(anonymous.Body), "profiles")
		}, 10*time.Second, 50*time.Millisecond, "%s did not observe the new anonymous grant", p.name)
	}
}

func descriptionSQL(t *testing.T, scoped *sql.DB, keyText string, envelope map[string]any) (bool, error) {
	t.Helper()
	return staticAdmissionSQL(t, scoped, keyText, envelope, "basyx_enforcement.description_allowed")
}

func staticAdmissionSQL(t *testing.T, scoped *sql.DB, keyText string, envelope map[string]any, function string) (bool, error) {
	t.Helper()
	key, err := hex.DecodeString(keyText)
	require.NoError(t, err)
	tx, err := scoped.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	bindReadTestEnvelope(t, tx, key, envelope)
	q, args, err := dialect.Select(goqu.Func(function)).ToSQL()
	require.NoError(t, err)
	var allowed bool
	err = tx.QueryRowContext(t.Context(), q, args...).Scan(&allowed)
	return allowed, err
}

func descriptionEnvelope(subject string) map[string]any {
	return map[string]any{"scope": "alpha", "method": "GET", "path": "/description", "identifier": "", "elementPath": "", "claims": map[string]string{"sub": subject}, "subjectKeys": []string{}}
}

func checkDescriptionSQL(t *testing.T, f *scopeFixture, key, subject string, want bool) {
	t.Helper()
	allowed, err := descriptionSQL(t, f.service(t, f.protected, "alpha"), key, descriptionEnvelope(subject))
	require.NoError(t, err)
	require.Equal(t, want, allowed)
}

func verifyDescriptionBinding(t *testing.T, f *scopeFixture, key string) {
	t.Helper()
	checkDescriptionSQL(t, f, key, "descriptionReader", true)
	checkDescriptionSQL(t, f, key, "descriptionStranger", false)
	checkDescriptionSQL(t, f, key, "descriptionMixed", true)
	checkDescriptionSQL(t, f, key, "descriptionData", true)
	for _, group := range []string{"operators", "auditors"} {
		req := descriptionEnvelope("descriptionMember")
		req["claims"] = map[string]any{"sub": "descriptionMember", "groups": []string{group}}
		allowed, err := descriptionSQL(t, f.service(t, f.protected, "alpha"), key, req)
		require.NoError(t, err)
		require.Equal(t, group == "operators", allowed)
	}
	for _, tc := range []struct {
		field string
		value any
	}{{"method", "POST"}, {"path", "/submodels"}, {"scope", "beta"}, {"identifier", "urn:unrelated"}, {"elementPath", "Part"}, {"limit", 1}} {
		req := descriptionEnvelope("descriptionReader")
		req[tc.field] = tc.value
		_, err := descriptionSQL(t, f.service(t, f.protected, "alpha"), key, req)
		require.True(t, common.IsPostgresErrorCode(err, "42501"), "%s: %v", tc.field, err)
	}
}

func TestDescriptionReadersUseIndependentActiveScopes(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.executeFixture(t.Context(), f.db, "isolated_admin_publisher"))
	keys := f.installReadKeys(t, f.protected, f.old)
	scopes := f.split()
	scopes[0].ProtectedReaders = []string{f.protected}
	scopes[1].ProtectedReaders = []string{f.old}
	require.NoError(t, f.migrate(t, scopes...))
	type binding struct{ scope, publisher, reader, subject string }
	cases := []binding{{"alpha", f.alpha, f.protected, "alphaReader"}, {"beta", f.beta, f.old, "betaReader"}}
	for _, b := range cases {
		publisher, err := abacpolicy.NewRepository(f.service(t, b.publisher, b.scope), b.scope, chi.NewRouter(), "")
		require.NoError(t, err)
		raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []map[string]any{elementReadTestRule(b.subject, "/description"), verificationRule(b.subject, common.VerificationPath, "EXECUTE")}}})
		require.NoError(t, err)
		_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "description-bound-scope")
		require.NoError(t, err)
	}
	for _, b := range cases {
		scoped := f.service(t, b.reader, b.scope)
		for _, other := range cases {
			req := descriptionEnvelope(other.subject)
			req["scope"] = b.scope
			allowed, err := descriptionSQL(t, scoped, keys[b.reader], req)
			require.NoError(t, err)
			require.Equal(t, other.subject == b.subject, allowed, "scope %s, subject %s", b.scope, other.subject)
			req["method"], req["path"] = http.MethodPost, common.VerificationPath
			allowed, err = staticAdmissionSQL(t, scoped, keys[b.reader], req, "basyx_enforcement.verification_allowed")
			require.NoError(t, err)
			require.Equal(t, other.subject == b.subject, allowed, "verify scope %s, subject %s", b.scope, other.subject)
		}
	}
}
