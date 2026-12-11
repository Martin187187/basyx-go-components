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
	"net/http"
	"testing"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const recentCD = auth.ConceptDescriptionRecentChangesPattern
const recentCDPrefix = "urn:fixture:cd-recent:"

func conceptRecentRules() []any {
	filter := elementReadTestRule("recentReader", recentCD, "$cd#idShort")
	filter["FORMULA"] = map[string]any{"$and": []any{filter["FORMULA"], queryFieldEquals("$cd#idShort", "Scheduled")}}
	named := elementReadTestRule("recentNamed", recentCD)
	named["OBJECTS"] = []map[string]string{{"IDENTIFIABLE": `$cd("urn:fixture:cd-recent:D")`}}
	return []any{filter, named}
}

func TestProtectedConceptDescriptionRecentChanges(t *testing.T) {
	t.Parallel()
	fixture, home, issuer, standalone, environment, _ := directCreateProcesses(t, "conceptdescriptionrepositoryservice", conceptRecentRules())
	storeConceptRecentFixtures(t, fixture)
	relation := linkedResourceGrantForConcept(t, fixture, recentCDPrefix+"D", issuer, "recentRelationOnly")
	require.True(t, insertGrant(t, home, relation))
	for _, api := range []environmentReadClient{standalone, environment} {
		checkConceptRecentChanges(t, api)
		masked := api.request(t, "recentReader", http.MethodGet, recentCD+"?cursor="+common.EncodeString(recentCDPrefix+"B"), nil, "")
		missing := api.request(t, "recentReader", http.MethodGet, recentCD+"?cursor="+common.EncodeString(recentCDPrefix+"missing"), nil, "")
		require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
		require.Equal(t, masked.Status, missing.Status, string(missing.Body))
		require.JSONEq(t, `{"paging_metadata":{},"result":[]}`, string(masked.Body))
		require.JSONEq(t, string(masked.Body), string(missing.Body))
		require.Equal(t, http.StatusForbidden, api.request(t, "recentRelationOnly", http.MethodGet, recentCD, nil, "").Status)
	}
}

func TestOrdinaryConceptDescriptionRecentChanges(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	storeConceptRecentFixtures(t, fixture)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": conceptRecentRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"ABAC_POLICY_SCOPE=concept-recent-legacy", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + fixture.url.String()}
	for _, name := range []string{"conceptdescriptionrepositoryservice", "aasenvironmentservice"} {
		checkConceptRecentChanges(t, environmentReadClient{base: startPolicyService(t, processBinary(t, name), env), issue: issue})
	}
}

func storeConceptRecentFixtures(t *testing.T, f *scopeFixture) {
	t.Helper()
	for _, item := range []struct{ suffix, name, created, updated string }{
		{"A", "Scheduled", "", ""},
		{"B", "Other", "2033-01-02T10:00:00Z", "2033-02-04T10:00:00Z"},
		{"C", "Scheduled", "2031-01-02T10:00:00Z", ""},
		{"D", "Scheduled", "2024-01-02T10:00:00Z", "2030-01-01T10:00:00.000000000+0000"},
		{"E", "Scheduled", "2032-01-02T10:00:00Z", "2032-02-04T10:00:00Z"},
	} {
		id := recentCDPrefix + item.suffix
		doc := map[string]any{"id": id, "idShort": item.name, "modelType": "ConceptDescription"}
		stamps := map[string]string{}
		if item.created != "" {
			stamps["createdAt"] = item.created
		}
		if item.updated != "" {
			stamps["updatedAt"] = item.updated
		}
		if len(stamps) > 0 {
			doc["administration"] = stamps
		}
		body, err := json.Marshal(doc)
		require.NoError(t, err)
		q, args, err := dialect.Insert("concept_description").Rows(goqu.Record{"id": id, "id_short": item.name, "data": string(body)}).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
}

func linkedResourceGrantForConcept(t *testing.T, f *scopeFixture, id, issuer, actor string) rebac.Grant {
	t.Helper()
	var uuid string
	require.NoError(t, readRow(t, f.db, dialect.From("concept_description").Select("auth_uuid").Where(goqu.C("id").Eq(id)), &uuid))
	g := grant(rebac.ResourceKey(rebac.TypeConceptDescription, uuid))
	g.Relation, g.SubjectIssuer, g.SubjectName = rebac.RelationViewer, issuer, actor
	g.SubjectKey = rebac.UserKey(issuer, actor)
	return g
}

func checkConceptRecentChanges(t *testing.T, client environmentReadClient) {
	t.Helper()
	d := map[string]string{"id": recentCDPrefix + "D", "createdAt": "2024-01-02T10:00:00Z", "updatedAt": "2030-01-01T10:00:00.000000000+0000"}
	e := map[string]string{"id": recentCDPrefix + "E", "createdAt": "2032-01-02T10:00:00Z", "updatedAt": "2032-02-04T10:00:00Z"}
	cutoff := "createdFrom=2031-01-01T00:00:00Z&updatedFrom=2030-01-01T10:00:00.000000999Z"
	for _, tc := range []struct {
		actor, query, next string
		expected           []map[string]string
	}{
		{"recentReader", "limit=2", "D", []map[string]string{}},
		{"recentReader", "limit=1&cursor=" + common.EncodeString(recentCDPrefix+"D"), "E", []map[string]string{d}},
		{"recentReader", cutoff, "", []map[string]string{d, e}},
		{"recentReader", cutoff + "&limit=1&cursor=" + common.EncodeString(recentCDPrefix+"A"), "D", []map[string]string{}},
		{"recentReader", "updatedFrom=2030-01-01T10:00:00.000001Z", "", []map[string]string{e}},
		{"recentNamed", "limit=1000", "", []map[string]string{d}},
	} {
		actual := client.request(t, tc.actor, http.MethodGet, recentCD+"?"+tc.query, nil, "")
		require.Equal(t, http.StatusOK, actual.Status, string(actual.Body))
		require.Empty(t, actual.Header.Get("ETag"))
		var page struct {
			Result   []map[string]string `json:"result"`
			Metadata map[string]string   `json:"paging_metadata"`
		}
		require.NoError(t, json.Unmarshal(actual.Body, &page))
		require.Equal(t, tc.expected, page.Result)
		if tc.next == "" {
			require.Empty(t, page.Metadata)
		} else {
			require.Equal(t, map[string]string{"cursor": common.EncodeString(recentCDPrefix + tc.next)}, page.Metadata)
		}
	}
	require.Equal(t, http.StatusForbidden, client.request(t, "noRecentGrant", http.MethodGet, recentCD, nil, "").Status)
	for _, bad := range []string{"limit=-1", "cursor=***", "updatedFrom=not-a-date"} {
		require.Equal(t, http.StatusBadRequest, client.request(t, "recentReader", http.MethodGet, recentCD+"?"+bad, nil, "").Status)
	}
}
