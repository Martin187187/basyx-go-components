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
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExistingSubmodelRepositoryExecutable(t *testing.T) {
	f := newFixture(t)
	binary := buildSubmodelRepository(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	ctx, cancel := context.WithCancel(t.Context())
	// #nosec G204 -- Runs only the repository binary built into this test's temporary directory.
	command := exec.CommandContext(ctx, binary)
	command.Env = append(os.Environ(),
		"RLS_PV_ENABLED=true",
		"RLS_PV_READER_DSN="+loginDSN(t, "rls_demo_reader", "reader-demo-only"),
		"RLS_PV_BROKER_DSN="+loginDSN(t, "rls_demo_broker", "broker-demo-only"),
		"RLS_PV_ISSUER="+f.issuer, "RLS_PV_AUDIENCE=rls-pv",
		"SERVER_HOST=127.0.0.1", "SERVER_PORT="+strconv.Itoa(port),
		"SERVER_CONTEXTPATH=/protected",
		"POSTGRES_DSN=", "POSTGRES_HOST=127.0.0.1", "POSTGRES_PORT=1",
		"POSTGRES_USER=unused", "POSTGRES_PASSWORD=unused", "POSTGRES_DBNAME=unused",
		"ABAC_ENABLED=true", "ABAC_MODELPATH=does-not-exist.json",
		"OIDC_TRUSTLISTPATH=does-not-exist.json",
	)
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	require.NoError(t, command.Start())
	stopped := make(chan struct{})
	var processErr error
	go func() { processErr = command.Wait(); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })

	base := "http://127.0.0.1:" + strconv.Itoa(port) + "/protected"
	token := f.token(t, "bob", nil)
	waitForRepository(t, base+submodelPath, token, stopped)

	for _, tc := range []struct {
		path            string
		status          int
		visible, hidden string
	}{
		{submodelPath, 200, "Temperature", "ServiceNote"},
		{elementsPath + "/OperatingData.Temperature", 200, "75", "Bearing"},
		{elementsPath + "/OperatingData.MaskedReading", 200, "MaskedReading", "888"},
		{countPath + "?idShort=PurchasePrice", 200, "0", "12000"},
		{"/submodels/" + base64.RawURLEncoding.EncodeToString([]byte("unknown")), 404, "", "Temperature"},
		{submodelPath + "/$value", 404, "", "888"},
	} {
		status, body := getFromRepository(t, base+tc.path, token)
		require.Equal(t, tc.status, status, body)
		if tc.visible != "" {
			require.Contains(t, body, tc.visible)
		}
		require.NotContains(t, body, tc.hidden)
	}
	select {
	case <-stopped:
		t.Fatalf("repository exited unexpectedly: %v", processErr)
	default:
	}
}

func buildSubmodelRepository(t *testing.T) string {
	t.Helper()
	name := "submodelrepositoryservice"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(t.TempDir(), name)
	root, err := filepath.Abs("../../../..")
	require.NoError(t, err)
	// #nosec G204 -- Uses a fixed repository target and test-owned output path, without request input.
	command := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/submodelrepositoryservice")
	command.Dir = root
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	return binary
}

func waitForRepository(t *testing.T, url, token string, stopped <-chan struct{}) {
	t.Helper()
	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if repositoryReady(t.Context(), url, token) {
			return
		}
		select {
		case <-stopped:
			t.Fatal("Submodel Repository stopped before becoming ready")
		case <-timeout.C:
			t.Fatal("Submodel Repository did not become ready")
		case <-ticker.C:
		}
	}
}

func repositoryReady(ctx context.Context, url, token string) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: time.Second}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode == http.StatusOK
}

func getFromRepository(t *testing.T, url, token string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response.StatusCode, string(body)
}
