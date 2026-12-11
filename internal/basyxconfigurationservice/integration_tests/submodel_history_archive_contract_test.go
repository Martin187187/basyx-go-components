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
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const archivedSubmodelHistoryID = "urn:fixture:submodel:archive-chain"
const absentStockSubmodelHistoryID = "urn:absent:stock-submodel-history"

var stockSubmodelHistoryIDs = []string{"YERPENDERPENDERP", "submodel-29cf5801-eabd-4e8b-8e6c-6fbf72c01037"}

func TestStockSubmodelHistoryOnOrdinaryServices(t *testing.T) {
	t.Parallel()
	stock := readPinnedStockSubmodelPolicy(t)
	issuer, issue := stockSubmodelHistoryIdentity(t)
	legacy, guarded := newFixture(t), newFixture(t)
	legacyDates := seedStockSubmodelHistory(t, legacy)
	guardedDates := seedStockSubmodelHistory(t, guarded)
	for _, fixture := range []*scopeFixture{legacy, guarded} {
		seedOrdinaryAttachmentReads(t, fixture)
	}
	pinned, protected := submodelProjectionEnvironments(t, legacy, guarded, issuer, stock)
	for _, name := range []string{"submodelrepositoryservice", "aasenvironmentservice"} {
		t.Run(name, func(t *testing.T) {
			bin := processBinary(t, name)
			first := environmentReadClient{base: startPolicyService(t, bin, pinned), issue: issue}
			second := environmentReadClient{base: startPolicyService(t, bin, protected), issue: issue}
			checkStockSubmodelHistoricalRoles(t, first, second)
			checkStockSubmodelHistoricalDates(t, first, second, legacyDates, guardedDates)
			checkStockSubmodelAttachments(t, first, second)
		})
	}
}

func stockSubmodelHistoryIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	roles := map[string]string{"admin": "admin", "userx": "editor", "usery": "editor", "usera": "viewer"}
	return issuer, func(user, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "sub": user, "exp": expiration.Unix()}
		if role, exists := roles[user]; exists {
			claims["role"] = role
		}
		if user == "usery" {
			claims["clear"] = 2
		}
		return sign(claims)
	}
}

func checkStockSubmodelAttachments(t *testing.T, clients ...environmentReadClient) {
	t.Helper()
	base := "/submodels/" + common.EncodeString(attachmentSubmodelID) + "/submodel-elements/"
	for _, client := range clients {
		readable := attachmentHTTP(t, client, "userx", base+"LegacyFile/attachment", nil)
		require.Equal(t, http.StatusOK, readable.status, string(readable.body))
		require.Equal(t, "legacy", string(readable.body))
		require.NotEmpty(t, readable.headers.Get("ETag"))
		missing := attachmentHTTP(t, client, "usera", base+"Missing/attachment", nil)
		require.Equal(t, http.StatusNotFound, missing.status, string(missing.body))
		require.Empty(t, missing.headers.Get("ETag"))
		denied := attachmentHTTP(t, client, "guest", base+"LegacyFile/attachment", nil)
		require.Equal(t, http.StatusForbidden, denied.status, string(denied.body))
		require.Empty(t, denied.headers.Get("ETag"))
	}
}

func seedStockSubmodelHistory(t *testing.T, f *scopeFixture) (dates historicalFixtureDates) {
	t.Helper()
	t.Run("record existing history using ordinary Submodel writes", func(t *testing.T) {
		bin := processBinary(t, "submodelrepositoryservice")
		endpoint := startPolicyService(t, bin, []string{
			"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "POSTGRES_DSN=" + f.url.String(),
			"SERVER_STRICTVERIFICATION=off", "BASYX_HISTORY_MODE=api", "BASYX_HISTORY_IMMUTABILITY=none",
			"BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL=10", "BASYX_HISTORY_RETENTION_DAYS=0",
			"BASYX_HISTORY_EVIDENCE_PROVIDER=none", "BASYX_HISTORY_INTEGRITY_ANCHOR_PROVIDER=none", "BASYX_EVENTING_FEED_ENABLED=false",
		})
		for _, fixture := range []string{"bodies/post/sophisticatedQuerySubmodel.json", "bodies/post/sub2.json"} {
			response := testenv.DoHTTP(t, http.MethodPost, endpoint+"/submodels", readArchivedQueryFixture(t, fixture), nil)
			require.Equal(t, http.StatusCreated, response.Status, string(response.Body))
		}
		dates = seedStandardSubmodelHistoryChain(t, f, endpoint)
	})
	return dates
}

func seedStandardSubmodelHistoryChain(t *testing.T, f *scopeFixture, endpoint string) historicalFixtureDates {
	t.Helper()
	doc := map[string]any{"modelType": "Submodel", "id": archivedSubmodelHistoryID, "idShort": "Before",
		"description":      []any{map[string]string{"language": "en", "text": strings.Repeat("Archived Submodel. ", 100)}},
		"submodelElements": []any{map[string]any{"modelType": "Blob", "idShort": "Evidence", "contentType": "text/plain", "value": "aGVsbG8="}}}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	response := testenv.DoHTTP(t, http.MethodPost, endpoint+"/submodels", raw, nil)
	require.Equal(t, http.StatusCreated, response.Status, string(response.Body))
	times := historicalFixtureDates{created: testenv.LatestHistoryTime(t, f.url.String(), history.TableSubmodel, archivedSubmodelHistoryID)}
	doc["idShort"] = "After"
	raw, err = json.Marshal(doc)
	require.NoError(t, err)
	path := endpoint + "/submodels/" + common.EncodeString(archivedSubmodelHistoryID)
	response = testenv.DoHTTP(t, http.MethodPut, path, raw, nil)
	require.Equal(t, http.StatusNoContent, response.Status, string(response.Body))
	times.updated = testenv.LatestHistoryTime(t, f.url.String(), history.TableSubmodel, archivedSubmodelHistoryID)
	response = testenv.DoHTTP(t, http.MethodDelete, path, nil, nil)
	require.Equal(t, http.StatusNoContent, response.Status, string(response.Body))
	times.deleted = testenv.LatestHistoryTime(t, f.url.String(), history.TableSubmodel, archivedSubmodelHistoryID)
	var count int64
	require.NoError(t, readRow(t, f.db, dialect.From(history.TableSubmodel).Select(goqu.COUNT("*")).Where(
		goqu.C("identifier").Eq(archivedSubmodelHistoryID), goqu.C("payload_type").Eq("diff")), &count))
	require.Positive(t, count)
	return times
}

func checkStockSubmodelHistoricalRoles(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	for _, id := range append(append([]string{}, stockSubmodelHistoryIDs...), absentStockSubmodelHistoryID) {
		path := "/submodels/" + common.EncodeString(id) + "/$history"
		for _, actor := range []string{"admin", "userx", "usery", "usera", "guest"} {
			t.Run(id+"/"+actor, func(t *testing.T) {
				want := legacy.request(t, actor, http.MethodGet, path, nil, "")
				got := guarded.request(t, actor, http.MethodGet, path, nil, "")
				expected := http.StatusNotFound
				if actor == "guest" {
					expected = http.StatusForbidden
				} else if actor == "admin" && id != absentStockSubmodelHistoryID {
					expected = http.StatusOK
				}
				require.Equal(t, expected, want.Status, string(want.Body))
				require.Equal(t, expected, got.Status, string(got.Body))
				require.Empty(t, want.Header.Get("ETag"))
				require.Empty(t, got.Header.Get("ETag"))
				compareHistoricalBodies(t, want, got)
			})
		}
	}
}

func checkStockSubmodelHistoricalDates(t *testing.T, legacy, guarded environmentReadClient, oldDates, newDates historicalFixtureDates) {
	t.Helper()
	path := "/submodels/" + common.EncodeString(archivedSubmodelHistoryID) + "/$history"
	for _, tc := range []struct {
		name      string
		oldDate   time.Time
		newDate   time.Time
		modifiers string
		status    int
		blob      bool
	}{
		{"prior to first snapshot", oldDates.created.Add(-time.Microsecond), newDates.created.Add(-time.Microsecond), "", http.StatusNotFound, false},
		{"snapshot default strips Blob value", oldDates.created, newDates.created, "", http.StatusOK, false},
		{"delta preserves requested Blob value", oldDates.updated, newDates.updated, "&extent=withBlobValue", http.StatusOK, true},
		{"core preserves archived elements and requested Blob value", oldDates.updated, newDates.updated, "&level=core&extent=withBlobValue", http.StatusOK, true},
		{"exact tombstone cutoff", oldDates.deleted, newDates.deleted, "", http.StatusNotFound, false},
		{"latest picks tombstone", time.Time{}, time.Time{}, "", http.StatusNotFound, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := legacy.request(t, "admin", http.MethodGet, historicalDatePath(path, tc.oldDate)+tc.modifiers, nil, "*")
			got := guarded.request(t, "admin", http.MethodGet, historicalDatePath(path, tc.newDate)+tc.modifiers, nil, "*")
			require.Equal(t, tc.status, want.Status, string(want.Body))
			require.Equal(t, tc.status, got.Status, string(got.Body))
			require.Empty(t, got.Header.Get("ETag"))
			compareHistoricalBodies(t, want, got)
			require.Equal(t, tc.blob, strings.Contains(string(got.Body), "aGVsbG8="))
		})
	}
}
