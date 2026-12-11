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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const shellArchiveDirectory = "../../aasrepository/security_tests"

type shellArchiveStep struct {
	Context        string
	Method         string
	Endpoint       string
	Data           string
	ExpectedStatus int
	Token          *struct{ User string }
}

func TestExactStockShellPoliciesThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	t.Run("deployment policy", func(t *testing.T) {
		stock, _ := loadStockShellNamePolicy(t)
		issuer, issue := stockShellNameIdentity(t)
		f, _, _, repository, environment, _ := directCreateProcessesWithRawPolicy(t, "aasrepositoryservice", stock, issuer, issue)
		storeStockShellNameFixtures(t, f)
		_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, storeStockShellNameFixtures)
		for index, candidate := range []environmentReadClient{repository, environment} {
			checkStockShellNamePointParity(t, legacy[index], candidate)
			verifyExactShellRead(t, legacy[index], candidate, "viewer", "/shells")
			verifyExactShellRead(t, legacy[index], candidate, "viewer", "/shells/$reference")
		}
	})
	t.Run("security archive", func(t *testing.T) {
		stock, _ := shippedShellAssetFormula(t)
		steps := loadShellArchiveSteps(t)
		for index, mount := range []string{"Repository", "Environment"} {
			t.Run(mount, func(t *testing.T) {
				issuer, issue := shellArchiveIdentity(t)
				services := []string{"BASYX_HISTORY_MODE=off", "BASYX_EVENTING_FEED_ENABLED=false"}
				_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, nil, services...)
				guarded := append(append([]string{}, services...), "REBAC_ENABLED=false")
				_, _, _, repository, environment, _ := directCreateProcessesWithRawPolicy(t, "aasrepositoryservice", stock, issuer, issue, guarded...)
				candidate := []environmentReadClient{repository, environment}
				checkStockShellArchive(t, steps, legacy[index], candidate[index])
			})
		}
	})
}

func shellArchiveIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(user, audience string, expiration time.Time) string {
		claims := map[string]any{"iss": issuer, "aud": audience, "exp": expiration.Unix(), "sub": user}
		switch user {
		case "usera":
			claims["role"] = "viewer"
		case "userx":
			claims["role"] = "editor"
		case "admin":
			claims["role"], claims["clear"] = "admin", 10
		}
		return sign(claims)
	}
}

func loadShellArchiveSteps(t *testing.T) []shellArchiveStep {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(shellArchiveDirectory, "it_config.json"))
	require.NoError(t, err)
	var steps []shellArchiveStep
	require.NoError(t, json.Unmarshal(raw, &steps))
	require.Len(t, steps, 45)
	return steps
}

func checkStockShellArchive(t *testing.T, steps []shellArchiveStep, legacy, candidate environmentReadClient) {
	t.Helper()
	deferred := 0
	for _, step := range steps {
		path := strings.TrimPrefix(step.Endpoint, "{{BASYX_IT_API_URL}}")
		if path == "/events" || path == "/.well-known/event-feed.json" || strings.HasSuffix(path, "/$history") {
			deferred++
			continue
		}
		t.Run(step.Context, func(t *testing.T) {
			body := shellArchiveBody(t, step.Data)
			want := shellArchiveRequest(t, legacy, step, path, body)
			got := shellArchiveRequest(t, candidate, step, path, body)
			require.Equal(t, step.ExpectedStatus, want.Status, string(want.Body))
			require.Equal(t, want.Status, got.Status, string(got.Body))
			expectedLocation := strings.Replace(want.Header.Get("Location"), legacy.base, candidate.base, 1)
			require.Equal(t, expectedLocation, got.Header.Get("Location"))
			compareExactShellSuccess(t, want, got, path)
		})
	}
	require.Equal(t, 7, deferred)
}

func shellArchiveBody(t *testing.T, fixture string) []byte {
	t.Helper()
	if fixture == "" {
		return nil
	}
	root, err := os.OpenRoot(shellArchiveDirectory)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	body, err := root.ReadFile(fixture)
	require.NoError(t, err)
	return body
}

func shellArchiveRequest(t *testing.T, api environmentReadClient, step shellArchiveStep, path string, body []byte) testenv.HTTPResult {
	t.Helper()
	if step.Token == nil {
		return testenv.DoHTTP(t, step.Method, api.base+path, body, nil)
	}
	return api.request(t, step.Token.User, step.Method, path, body, "")
}

func verifyExactShellRead(t *testing.T, legacy, candidate environmentReadClient, actor, path string) {
	t.Helper()
	want := legacy.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, want.Status, string(want.Body))
	got := candidate.request(t, actor, http.MethodGet, path, nil, "")
	require.Equal(t, want.Status, got.Status, string(got.Body))
	compareExactShellSuccess(t, want, got, path)
}

func compareExactShellSuccess(t *testing.T, want, got testenv.HTTPResult, path string) {
	t.Helper()
	if want.Status < http.StatusOK || want.Status >= http.StatusMultipleChoices {
		return
	}
	require.Equal(t, want.Header.Get("ETag") != "", got.Header.Get("ETag") != "")
	if len(want.Body) == 0 {
		require.Empty(t, got.Body)
		return
	}
	if strings.HasPrefix(path, "/shells/$recent-changes") {
		require.ElementsMatch(t, exactStockRecentIDs(t, want.Body), exactStockRecentIDs(t, got.Body))
		return
	}
	require.JSONEq(t, string(want.Body), string(got.Body))
}

func exactStockRecentIDs(t *testing.T, raw []byte) []string {
	t.Helper()
	var response struct{ Result []struct{ ID string } }
	require.NoError(t, json.Unmarshal(raw, &response))
	ids := make([]string, len(response.Result))
	for i, entry := range response.Result {
		ids[i] = entry.ID
	}
	return ids
}
