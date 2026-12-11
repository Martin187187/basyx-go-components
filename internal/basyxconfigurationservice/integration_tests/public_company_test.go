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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

func TestPublicCompanyOperationsBeforeAndAfterScopedMigration(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Give the original login its legacy grants only for the flag-off arm.
	require.NoError(t, f.executeFixture(t.Context(), f.db, "public_company_storage"))
	binary := processBinary(t, "companylookupservice")
	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprintf("scoped_%t", scoped), func(t *testing.T) {
			login := f.alpha
			if scoped {
				scopes := f.split()
				login = f.protected
				scopes[0].CompanyLogins = []string{login}
				require.NoError(t, f.migrate(t, scopes...))
			}
			runtime, err := testenv.NewComposeRuntime("company-public-it", []testenv.PortBinding{{Name: "api", EnvVar: "COMPANY_PUBLIC_IT_PORT"}})
			require.NoError(t, err)
			defer runtime.Release()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := exec.CommandContext(ctx, binary) // #nosec G204 -- executable built in the test-owned directory.
			ds := f.url
			ds.User = url.UserPassword(login, "scope-integration")
			cmd.Env = append(os.Environ(), "POSTGRES_DSN="+ds.String(), "SERVER_HOST=127.0.0.1", "SERVER_PORT="+strconv.Itoa(runtime.Port("api")),
				"RLS_PV_ENABLED="+strconv.FormatBool(scoped), "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "REBAC_ENABLED=true")
			logfile, err := os.CreateTemp(t.TempDir(), "company-*.log")
			require.NoError(t, err)
			defer func() { _ = logfile.Close() }()
			cmd.Stdout, cmd.Stderr = logfile, logfile
			require.NoError(t, cmd.Start())
			defer func() { cancel(); _ = cmd.Wait() }()
			base := runtime.LocalURL("api")
			require.Eventually(t, func() bool {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", nil)
				if err != nil {
					return false
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return false
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return resp.StatusCode == http.StatusOK
			}, 15*time.Second, 50*time.Millisecond)
			publicCompanyLifecycle(t, base)
		})
	}
}

func publicCompanyLifecycle(t *testing.T, base string) {
	t.Helper()
	const domain = "public.example.com"
	path := base + "/companies/" + common.EncodeString(domain)
	body := func(name string) []byte {
		return []byte(`{"idShort":"PublicCompany","domain":"public.example.com","name":"` + name + `","endpoints":[{"interface":"AAS-REGISTRY-3.0","protocolInformation":{"href":"https://public.example.com/registry","endpointProtocol":"HTTPS"}}]}`)
	}
	run := func(method, endpoint string, body []byte, status int) []byte {
		t.Helper()
		res := testenv.DoHTTP(t, method, endpoint, body, nil)
		require.Equal(t, status, res.Status, string(res.Body))
		return res.Body
	}
	run(http.MethodPost, base+"/companies", body("Created"), http.StatusCreated)
	require.Contains(t, string(run(http.MethodGet, base+"/companies", nil, http.StatusOK)), domain)
	require.Contains(t, string(run(http.MethodGet, path, nil, http.StatusOK)), "Created")
	run(http.MethodPut, path, body("Updated"), http.StatusOK)
	require.Contains(t, string(run(http.MethodGet, path, nil, http.StatusOK)), "Updated")
	run(http.MethodDelete, path, nil, http.StatusNoContent)
	run(http.MethodGet, path, nil, http.StatusNotFound)
}
