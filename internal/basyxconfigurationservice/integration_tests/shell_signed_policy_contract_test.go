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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
	jose "gopkg.in/go-jose/go-jose.v2"
)

const shellSigningSuffix = "/$signed"

func TestShippedShellAssetReadRuleThroughOrdinarySignedServices(t *testing.T) {
	stock, formula := shippedShellAssetFormula(t)
	issuer, sign := testTokenIssuer(t)
	issue := func(subject, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "role": subject, "exp": expiry.Unix()})
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	jwsOption := "JWS_PRIVATEKEYPATH=" + privateFile(t, t.TempDir(), "signing.pem", pemBytes)

	rules := shippedShellAssetReadRules(formula)
	viewerRule := rules[0].(map[string]any)
	objects := viewerRule["OBJECTS"].([]map[string]string)
	for _, id := range []string{shippedShellType, shippedShellKey, shippedShellBoth, shippedShellBlocked, shippedShellMissing} {
		objects = append(objects, map[string]string{"ROUTE": fullShellPath(id) + shellSigningSuffix})
	}
	viewerRule["OBJECTS"] = objects
	f, alpha, _, protected, protectedEnv, _ := directCreateProcessesWithIdentity(t, "aasrepositoryservice", rules, issuer, issue, jwsOption)
	storeShippedShellAssets(t, f)
	grant := linkedResourceGrant(t, f, rebac.TypeAAS, shippedShellBlocked, issuer, "viewer")
	require.True(t, insertGrant(t, alpha, grant))
	_, legacy := newShippedShellAssetLegacyFixture(t, issuer, issue, stock, storeShippedShellAssets, jwsOption)
	for i, api := range []environmentReadClient{protected, protectedEnv} {
		compareShippedSignedShells(t, legacy[i], api, &key.PublicKey)
		assertSignedShellDenials(t, legacy[i], api)
	}
}

func compareShippedSignedShells(t *testing.T, legacy, guarded environmentReadClient, key *rsa.PublicKey) {
	t.Helper()
	for _, row := range []struct{ actor, id string }{
		{"viewer", shippedShellType}, {"viewer", shippedShellKey}, {"viewer", shippedShellBoth}, {"editor", shippedShellType},
	} {
		path := fullShellPath(row.id) + shellSigningSuffix
		old := legacy.request(t, row.actor, http.MethodGet, path, nil, "")
		got := guarded.request(t, row.actor, http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusOK, old.Status, string(old.Body))
		require.Equal(t, old.Status, got.Status, string(got.Body))
		require.Equal(t, old.Header.Get("Content-Type"), got.Header.Get("Content-Type"))
		require.Empty(t, old.Header.Get("ETag"))
		require.Empty(t, got.Header.Get("ETag"))
		wantPayload := verifySignedShellPayload(t, old.Body, key)
		gotPayload := verifySignedShellPayload(t, got.Body, key)
		require.Equal(t, wantPayload, gotPayload)
	}
}

func verifySignedShellPayload(t *testing.T, compact []byte, key *rsa.PublicKey) []byte {
	t.Helper()
	message, err := jose.ParseSigned(string(compact))
	require.NoError(t, err)
	payload, err := message.Verify(key)
	require.NoError(t, err)
	return payload
}

func assertSignedShellDenials(t *testing.T, legacy, guarded environmentReadClient) {
	t.Helper()
	const actor = "viewer"
	ordinary := guarded.request(t, actor, http.MethodGet, fullShellPath(shippedShellBlocked), nil, "")
	require.Equal(t, http.StatusOK, ordinary.Status, string(ordinary.Body))
	for _, id := range []string{shippedShellBlocked, shippedShellMissing} {
		path := fullShellPath(id) + shellSigningSuffix
		old := legacy.request(t, actor, http.MethodGet, path, nil, "")
		got := guarded.request(t, actor, http.MethodGet, path, nil, "")
		require.Equal(t, http.StatusNotFound, old.Status, string(old.Body))
		require.Equal(t, old.Status, got.Status, string(got.Body))
		require.Empty(t, got.Header.Get("ETag"))
	}
}
