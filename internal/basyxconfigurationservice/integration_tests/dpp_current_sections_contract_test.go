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
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	currentTypedID      = "https://www.example.org/dpp/security-current-sections"
	currentTooMany      = "https://www.example.org/dpp/security-current-too-many"
	currentRelativeFile = "https://www.example.org/dpp/security-current-relative-file"
	currentManualURL    = "https://example.test/manual.pdf"
	currentTypedFile    = "https://www.example.org/dpp/security-current-file"
	currentTechSpec     = "urn:pilot:semantic:current-technical"
	currentCarbonSpec   = "urn:pilot:semantic:current-carbon"
)

func TestStockDPPCurrentTwoTypedSections(t *testing.T) {
	t.Parallel()
	legacy, candidate := newFixture(t), newFixture(t)
	for i, fixture := range []*scopeFixture{legacy, candidate} {
		t.Run([]string{"seed_legacy", "seed_candidate"}[i], func(t *testing.T) {
			seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
				"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + fixture.url.String(),
			})
			seedCurrentSectionPassport(t, seed, currentTypedID, "")
			seedCurrentSectionPassport(t, seed, stockHiddenDPP, "")
			seedCurrentSectionPassport(t, seed, currentTypedFile, currentManualURL)
			seedCurrentSectionPassport(t, seed, currentRelativeFile, "/documents/manual.pdf")
			seedCurrentOversizedPassport(t, seed)
		})
	}
	issuer, sign := testTokenIssuer(t)
	token := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": actor, "exp": expiry.Unix()})
	}
	fileBytes, err := os.ReadFile(stockDPPPolicyPath)
	require.NoError(t, err)
	dir := t.TempDir()
	file := privateFile(t, dir, "access-rules.json", fileBytes)
	require.NoError(t, candidate.executeFixture(t.Context(), candidate.db, "restrict_policy_follower"))
	key := migrateDPPHistoryReader(t, candidate, file)
	seedCurrentSectionGrants(t, legacy.db, nil, issuer)
	seedCurrentSectionGrants(t, candidate.service(t, candidate.alpha, "joint"), candidate.service(t, candidate.beta, "beta"), issuer)
	ref, guard := startDPPLookupPair(t, legacy, candidate, dir, file, issuer, key, true)
	verifyCurrentSectionPassports(t, ref, guard, token)
	verifyCurrentExternalFile(t, ref, guard, token)
	verifyCurrentSectionScope(t, guard, token)
}

func seedCurrentSectionPassport(t *testing.T, endpoint, passport, fileURL string) {
	t.Helper()
	technical := map[string]any{
		"WarrantyMonths": 24, "Dimensions": map[string]any{"Width": 120, "Height": 80},
		"SerialNumbers": []string{"SN-002", "SN-001"},
		"Description":   []map[string]string{{"language": "en", "value": "Description"}, {"language": "de", "value": "Beschreibung"}},
	}
	if fileURL != "" {
		technical["Manual"] = map[string]string{"url": fileURL, "contentType": "application/pdf", "resourceTitle": "Manual", "language": "en-GB"}
	}
	seedDPPWithHeader(t, endpoint, passport, "urn:pilot:current:product", map[string]any{
		"facilityId": "stock-plant", "contentSpecificationIds": []string{currentTechSpec, currentCarbonSpec},
		currentTechSpec: technical, currentCarbonSpec: map[string]any{"Pcf": 4180.75, "Methods": []string{"ISO 14067", "ISO 14044"}},
	})
}

func seedCurrentSectionGrants(t *testing.T, same, other *sql.DB, issuer string) {
	t.Helper()
	var shell string
	require.NoError(t, readRow(t, same, dialect.From("aas").Where(goqu.C("aas_id").Eq(currentTypedID)).Select("auth_uuid"), &shell))
	query, args, err := dialect.From("submodel").Where(goqu.C("submodel_identifier").Like(currentTypedID + "/submodels/%")).
		Select("auth_uuid").Order(goqu.C("submodel_identifier").Asc()).Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := same.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var members []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		members = append(members, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, members, 3)
	for _, actor := range []string{"allMembers", "missingMember", "otherScope"} {
		assignCurrentMemberGrant(t, same, issuer, actor, "aas:"+shell)
		for i, member := range members {
			if i < 2 || actor == "allMembers" {
				assignCurrentMemberGrant(t, same, issuer, actor, "submodel:"+member)
			} else if actor == "otherScope" && other != nil {
				assignCurrentMemberGrant(t, other, issuer, actor, "submodel:"+member)
			}
		}
	}
}

func assignCurrentMemberGrant(t *testing.T, db *sql.DB, issuer, actor, object string) {
	t.Helper()
	g := grant(object)
	g.SubjectName, g.SubjectIssuer, g.SubjectKey, g.Relation = actor, issuer, rebac.Principal{Issuer: issuer, Subject: actor}.UserKey(), "viewer"
	require.True(t, insertGrant(t, db, g))
}

func verifyCurrentSectionPassports(t *testing.T, reference, guarded string, token dppToken) {
	t.Helper()
	for _, representation := range []string{"compressed", "full"} {
		path := "/v1/dpps/" + url.PathEscape(currentTypedID) + "?representation=" + representation
		for _, actor := range []string{"viewer", "martin", "allMembers"} {
			t.Run(actor+"/"+representation, func(t *testing.T) {
				headers := dppHeaders(token, actor)
				legacy := testenv.DoHTTP(t, http.MethodGet, reference+path, nil, headers)
				candidate := testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, headers)
				require.Equal(t, http.StatusOK, legacy.Status, string(legacy.Body))
				require.Equal(t, http.StatusOK, candidate.Status, string(candidate.Body))
				require.JSONEq(t, string(legacy.Body), string(candidate.Body))
				tag := legacy.Header.Get("ETag")
				require.NotEmpty(t, tag)
				require.Equal(t, tag, candidate.Header.Get("ETag"))
				headers["If-None-Match"] = tag
				unchanged := testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, headers)
				require.Equal(t, http.StatusNotModified, unchanged.Status, string(unchanged.Body))
				require.Empty(t, unchanged.Body)
			})
		}
	}
	hidden := "/v1/dpps/" + url.PathEscape(stockHiddenDPP)
	for _, endpoint := range []string{reference, guarded} {
		reply := testenv.DoHTTP(t, http.MethodGet, endpoint+hidden, nil, dppHeaders(token, "martin"))
		require.Equal(t, http.StatusNotFound, reply.Status, string(reply.Body))
		require.Empty(t, reply.Header.Get("ETag"))
	}
}

func verifyCurrentSectionScope(t *testing.T, guarded string, token dppToken) {
	t.Helper()
	for _, actor := range []string{"missingMember", "otherScope"} {
		reply := testenv.DoHTTP(t, http.MethodGet, guarded+"/v1/dpps/"+url.PathEscape(currentTypedID), nil, dppHeaders(token, actor))
		require.Equal(t, http.StatusNotFound, reply.Status, string(reply.Body))
		require.Empty(t, reply.Header.Get("ETag"))
		require.NotContains(t, string(reply.Body), "SN-002")
	}
	for _, passport := range []string{currentRelativeFile, currentTooMany} {
		reply := testenv.DoHTTP(t, http.MethodGet, guarded+"/v1/dpps/"+url.PathEscape(passport), nil, dppHeaders(token, "viewer"))
		require.Equal(t, http.StatusServiceUnavailable, reply.Status, string(reply.Body))
		require.Empty(t, reply.Header.Get("ETag"))
		require.NotContains(t, string(reply.Body), "manual.pdf")
	}
}

func verifyCurrentExternalFile(t *testing.T, reference, guarded string, token dppToken) {
	t.Helper()
	for _, representation := range []string{"compressed", "full"} {
		path := "/v1/dpps/" + url.PathEscape(currentTypedFile) + "?representation=" + representation
		headers := dppHeaders(token, "viewer")
		legacy := testenv.DoHTTP(t, http.MethodGet, reference+path, nil, headers)
		candidate := testenv.DoHTTP(t, http.MethodGet, guarded+path, nil, headers)
		require.Equal(t, http.StatusOK, legacy.Status, string(legacy.Body))
		require.Equal(t, http.StatusOK, candidate.Status, string(candidate.Body))
		require.JSONEq(t, string(legacy.Body), string(candidate.Body))
		require.Contains(t, string(candidate.Body), currentManualURL)
		require.Contains(t, string(candidate.Body), `"resourceTitle":"Manual"`)
		require.Contains(t, string(candidate.Body), `"language":"en-GB"`)
		require.NotEmpty(t, candidate.Header.Get("ETag"))
		require.Equal(t, legacy.Header.Get("ETag"), candidate.Header.Get("ETag"))
	}
}

func seedCurrentOversizedPassport(t *testing.T, endpoint string) {
	t.Helper()
	const extra = "urn:pilot:semantic:current-extra"
	seedDPPWithHeader(t, endpoint, currentTooMany, "urn:pilot:current:oversized", map[string]any{
		"contentSpecificationIds": []string{currentTechSpec, currentCarbonSpec, extra},
		currentTechSpec:           map[string]string{"Property": "technical"},
		currentCarbonSpec:         map[string]string{"Property": "carbon"},
		extra:                     map[string]string{"Property": "extra"},
	})
}

func TestCurrentDPPSectionsHonorCompleteAlternative(t *testing.T) {
	f := newFixture(t)
	t.Run("seed", func(t *testing.T) {
		seed := startPolicyService(t, processBinary(t, "dppapiservice"), []string{
			"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "POSTGRES_DSN=" + f.url.String(),
		})
		seedCurrentSectionPassport(t, seed, stockHiddenDPP, "")
	})
	issuer, sign := testTokenIssuer(t)
	token := func(actor, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": actor, "role": "martin", "exp": expiry.Unix()})
	}
	dir := t.TempDir()
	file := privateFile(t, dir, "overlap.json", currentSectionsOverlapPolicy(t))
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	key := migrateDPPHistoryReader(t, f, file)
	env := dppProcessEnvironment(t, dir, file, issuer, false)
	endpoint := startRestrictedDPPAt(t, f, dir, env, key, policyProcessDSN(f, f.protected))
	path := endpoint + "/v1/dpps/" + url.PathEscape(stockHiddenDPP)
	hidden := testenv.DoHTTP(t, http.MethodGet, path, nil, dppHeaders(token, "martin"))
	require.Equal(t, http.StatusNotFound, hidden.Status, string(hidden.Body))
	visible := testenv.DoHTTP(t, http.MethodGet, path, nil, dppHeaders(token, "overlapCurrent"))
	require.Equal(t, http.StatusOK, visible.Status, string(visible.Body))
	require.Contains(t, string(visible.Body), stockHiddenDPP)
	require.Contains(t, string(visible.Body), "SN-002")
	require.NotEmpty(t, visible.Header.Get("ETag"))
}

func currentSectionsOverlapPolicy(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(stockDPPPolicyPath)
	require.NoError(t, err)
	var policy map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &policy))
	definition := policy["AllAccessPermissionRules"]
	var rules []json.RawMessage
	require.NoError(t, json.Unmarshal(definition["rules"], &rules))
	rules = append(rules, json.RawMessage(`{"ACL":{"ACCESS":"ALLOW","RIGHTS":["READ"],"ATTRIBUTES":[{"CLAIM":"sub"}]},"OBJECTS":[{"ROUTE":"/v1/dpps/*"}],"FORMULA":{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"overlapCurrent"}]}}`))
	definition["rules"], err = json.Marshal(rules)
	require.NoError(t, err)
	encoded, err := json.Marshal(policy)
	require.NoError(t, err)
	return encoded
}
