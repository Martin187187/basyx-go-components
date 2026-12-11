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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	commonmodel "github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const archivedShellHistoryChain = "urn:fixture:shell:history:chain"

type historicalFixtureDates struct {
	created, updated, deleted time.Time
}

func TestProtectedShellHistoryUsesExistingOrdinaryArchive(t *testing.T) {
	t.Parallel()
	stock, _ := shippedShellAssetFormula(t)
	issuer, issue := shellArchiveIdentity(t)

	f := newFixture(t)
	guardedDates := seedShellHistoryThroughLegacyHTTP(t, f)
	_, _, _, repository, environment, _ := startDirectCreateProcesses(t, f, "aasrepositoryservice", stock, issuer, issue,
		"REBAC_ENABLED=false", "BASYX_HISTORY_MODE=off", "BASYX_EVENTING_FEED_ENABLED=false")
	var legacyDates historicalFixtureDates
	_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, func(t *testing.T, f *scopeFixture) {
		legacyDates = seedShellHistoryThroughLegacyHTTP(t, f)
	}, "BASYX_HISTORY_MODE=off", "BASYX_EVENTING_FEED_ENABLED=false")

	for i, candidate := range []environmentReadClient{repository, environment} {
		t.Run([]string{"repository", "environment"}[i], func(t *testing.T) {
			checkExactArchivedShellHistory(t, legacy[i], candidate)
			checkGuardedShellHistoryDates(t, legacy[i], candidate, legacyDates, guardedDates)
		})
	}
}

func seedShellHistoryThroughLegacyHTTP(t *testing.T, f *scopeFixture) (dates historicalFixtureDates) {
	t.Helper()
	t.Run("record existing history using ordinary Shell writes", func(t *testing.T) {
		endpoint := startPolicyService(t, processBinary(t, "aasrepositoryservice"), []string{
			"RLS_PV_ENABLED=false", "ABAC_ENABLED=false", "REBAC_ENABLED=false", "POSTGRES_DSN=" + f.url.String(),
			"SERVER_STRICTVERIFICATION=off", "BASYX_HISTORY_MODE=api", "BASYX_HISTORY_IMMUTABILITY=none",
			"BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL=10", "BASYX_HISTORY_RETENTION_DAYS=0",
			"BASYX_HISTORY_EVIDENCE_PROVIDER=none", "BASYX_HISTORY_INTEGRITY_ANCHOR_PROVIDER=none", "BASYX_EVENTING_FEED_ENABLED=false",
		})
		for _, fixture := range []string{"bodies/post/viewerAllowed.json", "bodies/post/viewerHidden.json"} {
			written := testenv.DoHTTP(t, http.MethodPost, endpoint+"/shells", shellArchiveBody(t, fixture), nil)
			require.Equal(t, http.StatusCreated, written.Status, string(written.Body))
		}
		dates = seedShellHistoryChain(t, f, endpoint)
	})
	return dates
}

func seedShellHistoryChain(t *testing.T, f *scopeFixture, endpoint string) historicalFixtureDates {
	t.Helper()
	doc := map[string]any{"modelType": "AssetAdministrationShell", "id": archivedShellHistoryChain, "idShort": "Before",
		"assetInformation": map[string]any{"assetKind": "Instance", "globalAssetId": "urn:asset:history-chain"},
		"description":      []any{map[string]string{"language": "en", "text": strings.Repeat("Archived Shell. ", 100)}}}
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	written := testenv.DoHTTP(t, http.MethodPost, endpoint+"/shells", body, nil)
	require.Equal(t, http.StatusCreated, written.Status, string(written.Body))
	dates := historicalFixtureDates{created: testenv.LatestHistoryTime(t, f.url.String(), history.TableAAS, archivedShellHistoryChain)}
	doc["idShort"] = "After"
	body, err = json.Marshal(doc)
	require.NoError(t, err)
	path := endpoint + "/shells/" + common.EncodeString(archivedShellHistoryChain)
	written = testenv.DoHTTP(t, http.MethodPut, path, body, nil)
	require.Equal(t, http.StatusNoContent, written.Status, string(written.Body))
	dates.updated = testenv.LatestHistoryTime(t, f.url.String(), history.TableAAS, archivedShellHistoryChain)
	written = testenv.DoHTTP(t, http.MethodDelete, path, nil, nil)
	require.Equal(t, http.StatusNoContent, written.Status, string(written.Body))
	dates.deleted = testenv.LatestHistoryTime(t, f.url.String(), history.TableAAS, archivedShellHistoryChain)
	var count int64
	require.NoError(t, readRow(t, f.db, dialect.From(history.TableAAS).Select(goqu.COUNT("*")).Where(
		goqu.C("identifier").Eq(archivedShellHistoryChain), goqu.C("payload_type").Eq("diff")), &count))
	require.Positive(t, count)
	return dates
}

func checkExactArchivedShellHistory(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	checked := 0
	for _, step := range loadShellArchiveSteps(t) {
		path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}")
		if !strings.HasSuffix(path, "/$history") {
			continue
		}
		checked++
		t.Run(step.Context, func(t *testing.T) {
			want := shellArchiveRequest(t, legacy, step, path, nil)
			got := shellArchiveRequest(t, guarded, step, path, nil)
			require.Equal(t, step.ExpectedStatus, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			require.Empty(t, want.Header.Get("ETag"))
			require.Empty(t, got.Header.Get("ETag"))
			compareHistoricalBodies(t, want, got)
		})
	}
	require.Equal(t, 4, checked)
}

func checkGuardedShellHistoryDates(t *testing.T, legacy, guarded environmentReadClient, oldDates, newDates historicalFixtureDates) {
	t.Helper()
	path := "/shells/" + common.EncodeString(archivedShellHistoryChain) + "/$history"
	for _, tc := range []struct {
		name      string
		oldDate   time.Time
		newDate   time.Time
		status    int
		archiveID string
	}{
		{"prior to first snapshot", oldDates.created.Add(-time.Microsecond), newDates.created.Add(-time.Microsecond), http.StatusNotFound, ""},
		{"checked snapshot", oldDates.created, newDates.created, http.StatusOK, "Before"},
		{"checked delta", oldDates.updated, newDates.updated, http.StatusOK, "After"},
		{"checked tombstone", oldDates.deleted, newDates.deleted, http.StatusNotFound, ""},
		{"latest tombstone", time.Time{}, time.Time{}, http.StatusNotFound, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := legacy.request(t, "admin", http.MethodGet, historicalDatePath(path, tc.oldDate), nil, "*")
			got := guarded.request(t, "admin", http.MethodGet, historicalDatePath(path, tc.newDate), nil, "*")
			require.Equal(t, tc.status, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			require.Empty(t, got.Header.Get("ETag"))
			compareHistoricalBodies(t, want, got)
			if tc.archiveID != "" {
				var doc struct{ IDShort string }
				require.NoError(t, json.Unmarshal(got.Body, &doc))
				require.Equal(t, tc.archiveID, doc.IDShort)
			}
		})
	}
	denied := guarded.request(t, "userx", http.MethodGet, historicalDatePath(path, newDates.created), nil, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	require.Empty(t, denied.Header.Get("ETag"))
}

func compareHistoricalBodies(t *testing.T, want, got testenv.HTTPResult) {
	t.Helper()
	if want.Status == http.StatusOK {
		require.JSONEq(t, string(want.Body), string(got.Body))
		return
	}
	var expected, observed commonmodel.Result
	require.NoError(t, json.Unmarshal(want.Body, &expected))
	require.NoError(t, json.Unmarshal(got.Body, &observed))
	for i := range expected.Messages {
		expected.Messages[i].Timestamp = ""
	}
	for i := range observed.Messages {
		observed.Messages[i].Timestamp = ""
	}
	require.Equal(t, expected, observed)
}

func historicalDatePath(path string, date time.Time) string {
	if date.IsZero() {
		return path
	}
	return path + "?date=" + url.QueryEscape(date.UTC().Format(time.RFC3339Nano))
}
