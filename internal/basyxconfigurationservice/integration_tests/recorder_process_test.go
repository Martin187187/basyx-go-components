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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder/protocol"
	smapi "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/api"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	smcontroller "github.com/eclipse-basyx/basyx-go-components/pkg/submodelrepositoryapi"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

const recorderPeer = "spiffe://integration.test/submodel-api"

type recordingPeer struct {
	clientCert, clientKey string
	client, wrong         *http.Client
	ca, cert, key         string
}

func TestPrivateRecorderProcess(t *testing.T) {
	f := newFixture(t)
	seedProtectedMutation(t, f.db)
	var smid int64
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(protectedMutationSM)), &smid))
	q, params, err := dialect.Insert("submodel_payload").Rows(goqu.Record{"submodel_id": smid}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, params...)
	require.NoError(t, err)
	key := f.installSigningKey(t, f.protected)
	scopes := recorderControllerScope(t, f)
	scopes[0].Recorders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	for _, index := range []string{"recorder_history_artifact_intent", "recorder_mutation_artifact_intent"} {
		var installed bool
		require.NoError(t, readRow(t, f.db, dialect.Select(goqu.Func("to_regclass", "public."+index).IsNotNull()), &installed))
		require.True(t, installed, index)
	}
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(protectedMutationPolicy), "recorder-fixture")
	require.NoError(t, err)
	checkStoredPostFingerprint(t, f, key)
	publicContext, publicDB := openRecorderController(t, f)
	databaseIdentity, err := common.EnforcementDatabaseFingerprint(publicContext)
	require.NoError(t, err)
	dir := t.TempDir()
	peer := recorderTestTLS(t, dir)
	issuer, token := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "private-api"}})
	require.NoError(t, err)
	trustPath := privateFile(t, dir, "trust.json", trust)
	config, err := json.Marshal(map[string]any{"history": map[string]any{"mode": "audit", "fullSnapshotInterval": 1, "auditIdentityMode": "none"}, "abac": map[string]any{"enabled": true, "policyScope": "alpha"}, "oidc": map[string]any{"trustlistPath": trustPath}})
	require.NoError(t, err)
	dsn := f.url
	fault := newCommitFault(t, dsn.Host)
	dsn.Host = fault.listener.Addr().String()
	dsn.User = url.UserPassword(f.protected, "scope-integration")
	env := []string{"BASYX_RECORDER_PEER_URI=" + recorderPeer, "BASYX_RECORDER_CERT=" + peer.cert, "BASYX_RECORDER_KEY=" + peer.key,
		"BASYX_RECORDER_CLIENT_CA=" + peer.ca, "BASYX_RECORDER_CONFIG=" + privateFile(t, dir, "service.yaml", config),
		"RLS_PV_ENABLED=true", "RLS_PV_RECORDER_DSN=" + dsn.String(), "RLS_PV_RECORDER_BINDING_KEY_FILE=" + privateFile(t, dir, "bind.key", []byte(hex.EncodeToString(key)))}
	binary := processBinary(t, "policyrecorder")
	start := func() (string, func()) { return startRecorderProcess(t, dir, binary, env) }
	address, stop := start()
	endpoint := func() string {
		return address + "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value"
	}
	request := func(id, subject, value, tag string) *http.Request {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, endpoint(), strings.NewReader(value))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+subject)
		req.Header.Set("X-BaSyx-Recorder-Attempt", id)
		req.Header.Set("X-BaSyx-Recorder-Scope", "alpha")
		req.Header.Set(protocol.DatabaseIdentity, databaseIdentity)
		req.Header.Set("X-BaSyx-Recorder-Profile", "audit-snapshot")
		req.Header.Set("X-BaSyx-Recorder-Require-If-Match", "false")
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		return req
	}
	writer := token("writer", "private-api", time.Now().Add(time.Hour))
	assertRecorderDatabaseHeader(t, f.db, peer.client, func() *http.Request {
		return request(uuid.NewString(), writer, `"next"`, "")
	}, databaseIdentity)
	bad := token("writer", "other-api", time.Now().Add(time.Hour))
	checkRecorderResponse(t, peer.client, request(uuid.NewString(), bad, `"next"`, ""), 401)
	checkRecorderResponse(t, peer.client, request(uuid.NewString(), token("writer", "private-api", time.Now().Add(-time.Hour)), `"next"`, ""), 401)
	checkRecorderResponse(t, peer.wrong, request(uuid.NewString(), writer, `"next"`, ""), 403)
	denied := uuid.NewString()
	checkRecorderResponse(t, peer.client, request(denied, token("viewer", "private-api", time.Now().Add(time.Hour)), `"next"`, ""), 403)
	ref := conditional.Ref(conditional.KindSubmodel, protectedMutationSM)
	query, args, err := conditional.RevisionUpsertDataset(ref).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	prior, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.True(t, exists)
	priorTag := conditional.ConcurrencyETag(ref, prior)
	id := uuid.NewString()
	lost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		resp, err := peer.client.Do(request(id, writer, `"next"`, priorTag))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_ = resp.Body.Close()
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = c.Close()
		}
	}))
	defer lost.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, lost.URL, nil)
	require.NoError(t, err)
	resp, err := lost.Client().Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)
	current, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.True(t, exists)
	require.Greater(t, current, prior, "the database committed before the response was lost")
	stop()
	address, stop = start()
	defer stop()
	header := checkRecorderResponse(t, peer.client, request(id, writer, `"next"`, priorTag), 204)
	require.Equal(t, conditional.ConcurrencyETag(ref, current), header.Get("ETag"))
	require.Equal(t, databaseIdentity, header.Get(protocol.DatabaseIdentity))
	checkRecorderResponse(t, peer.client, request(id, writer, `"tentative"`, priorTag), 409)
	stale := uuid.NewString()
	checkRecorderResponse(t, peer.client, request(stale, writer, `"tentative"`, priorTag), 412)
	checkRecorderResponse(t, peer.client, request(stale, writer, `"tentative"`, priorTag), 412)
	again, _ := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.Equal(t, current, again)
	stop()
	address, stop = start()
	defer stop()
	fault.armed.Store(true)
	ambiguous := uuid.NewString()
	tag := conditional.ConcurrencyETag(ref, current)
	reply := checkRecorderResponse(t, peer.client, request(ambiguous, writer, `"tentative"`, tag), 204)
	select {
	case <-fault.dropped:
	case <-time.After(2 * time.Second):
		t.Fatal("database COMMIT acknowledgement was not interrupted")
	}
	final, exists := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.True(t, exists)
	require.Greater(t, final, current)
	require.Equal(t, conditional.ConcurrencyETag(ref, final), reply.Get("ETag"))
	checkRecorderResponse(t, peer.client, request(ambiguous, writer, `"tentative"`, tag), 204)
	unchanged, _ := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.Equal(t, final, unchanged)
	verifyRecorderHistory(t, f.db, protectedMutationSM, 2)
	public := newPublicRecorderAPI(publicContext, t, publicDB, peer, address, trustPath)
	sendPublic := func(subject, body, tag string, want int) http.Header {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, public.URL+"/submodels/"+base64.URLEncoding.EncodeToString([]byte(protectedMutationSM))+"/submodel-elements/Reading/$value", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+subject)
		req.Header.Set("Content-Type", "application/json")
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		return checkRecorderResponse(t, public.Client(), req, want)
	}
	currentTag := conditional.ConcurrencyETag(ref, final)
	sendPublic(token("viewer", "private-api", time.Now().Add(time.Hour)), `"next"`, "", 403)
	sendPublic(writer, `"blocked"`, "", 500)
	sendPublic(writer, `"next"`, priorTag, 412)
	publicHeader := sendPublic(writer, `"next"`, currentTag, 204)
	publicRevision, _ := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.Greater(t, publicRevision, final)
	require.Equal(t, conditional.ConcurrencyETag(ref, publicRevision), publicHeader.Get("ETag"))
	verifyRecorderHistory(t, f.db, protectedMutationSM, 3)
	verifyConcurrentRecorderHistory(t, f, public, writer)
	assertWrongRecorderDatabase(t, f, peer, address, trustPath, writer)
	beforeShutdown, _ := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	stop()
	sendPublic(writer, `"tentative"`, "", 503)
	afterShutdown, _ := testenv.ResourceRevision(t, f.db, "submodel", protectedMutationSM)
	require.Equal(t, beforeShutdown, afterShutdown)
}

func verifyConcurrentRecorderHistory(t *testing.T, f *scopeFixture, public *httptest.Server, token string) {
	t.Helper()
	barrier, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	var writes errgroup.Group
	defer func() {
		_ = barrier.Rollback()
		_ = writes.Wait()
	}()
	var ignored any
	recorderSQL(t, barrier, dialect.Select(goqu.Func("pg_advisory_xact_lock", goqu.Func("hashtextextended", "submodel_history:"+protectedMutationSM, 0))), &ignored)
	for _, body := range []string{`"old"`, `"tentative"`} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, public.URL+"/submodels/"+common.EncodeString(protectedMutationSM)+"/submodel-elements/Reading/$value", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		writes.Go(func() error {
			resp, err := public.Client().Do(req)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusNoContent {
				payload, _ := io.ReadAll(resp.Body)
				return fmt.Errorf("public PATCH received %d: %s", resp.StatusCode, payload)
			}
			return nil
		})
	}
	waiters := dialect.From("pg_catalog.pg_stat_activity").Select(goqu.COUNT("*")).Where(goqu.Ex{"datname": goqu.Func("current_database"), "usename": f.protected, "wait_event": "advisory"})
	require.Eventually(t, func() bool {
		var n int
		return readRow(t, f.db, waiters, &n) == nil && n == 2
	}, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, barrier.Commit())
	require.NoError(t, writes.Wait())
	verifyRecorderHistory(t, f.db, protectedMutationSM, 5)
}

func checkRecorderResponse(t *testing.T, client *http.Client, req *http.Request, expected int) http.Header {
	t.Helper()
	response, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, expected, response.StatusCode, string(body))
	return response.Header
}

func privateFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer func() { require.NoError(t, root.Close()) }()
	require.NoError(t, root.WriteFile(name, data, 0600))
	return filepath.Join(dir, name)
}

func startRecorderProcess(t *testing.T, dir, bin string, env []string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	cmd := exec.CommandContext(t.Context(), bin)
	cmd.Env = append(os.Environ(), env...)
	cmd.Env = append(cmd.Env, "BASYX_RECORDER_LISTEN="+address)
	log, err := os.CreateTemp(dir, "recorder-*.log")
	require.NoError(t, err)
	cmd.Stderr, cmd.Stdout = log, log
	require.NoError(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() {
		if cmd.Process.Signal(os.Interrupt) == nil {
			<-done
		}
		_ = log.Close()
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = log.Close() })
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return "https://" + address, stop
		}
		select {
		case err = <-done:
			data, _ := os.ReadFile(log.Name())
			t.Fatalf("recorder exited: %v, %s", err, data)
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatal("recorder did not open its private listener")
	return "", nil
}

func recorderTestIdentity(t *testing.T) (string, func(string, string, time.Time) string) {
	t.Helper()
	issuer, sign := testTokenIssuer(t)
	return issuer, func(subject, audience string, expiry time.Time) string {
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": expiry.Unix()})
	}
}

func testTokenIssuer(t *testing.T) (string, func(map[string]any) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	h := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "test", Algorithm: oidc.RS256}}}
	server := httptest.NewServer(h)
	h.SetIssuer(server.URL)
	t.Cleanup(server.Close)
	return server.URL, func(values map[string]any) string {
		claims, err := json.Marshal(values)
		require.NoError(t, err)
		return oidctest.SignIDToken(key, "test", oidc.RS256, string(claims))
	}
}

func recorderTestTLS(t *testing.T, dir string) recordingPeer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "recorder test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	files := recordingPeer{ca: privateFile(t, dir, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))}
	makeCert := func(serial int64, uri string) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
		if uri == "" {
			cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			u, err := url.Parse(uri)
			require.NoError(t, err)
			cert.URIs = []*url.URL{u}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, root, k.Public(), key)
		require.NoError(t, err)
		pk, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	}
	cert, pk := makeCert(2, "")
	files.cert, files.key = privateFile(t, dir, "server.crt", cert), privateFile(t, dir, "server.key", pk)
	client := func(n int64, uri string) *http.Client {
		cert, pk := makeCert(n, uri)
		if uri == recorderPeer {
			files.clientCert = privateFile(t, dir, "api.crt", cert)
			files.clientKey = privateFile(t, dir, "api.key", pk)
		}
		pair, err := tls.X509KeyPair(cert, pk)
		require.NoError(t, err)
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{pair}}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 8 * time.Second}
	}
	files.client, files.wrong = client(3, recorderPeer), client(4, "spiffe://integration.test/different-api")
	return files
}

func newPublicRecorderAPI(poolContext context.Context, t *testing.T, apiDB *sql.DB, peer recordingPeer, address, trustPath string) *httptest.Server {
	t.Helper()
	t.Setenv("RLS_PV_RECORDER_URL", address)
	t.Setenv("RLS_PV_RECORDER_CA_FILE", peer.ca)
	t.Setenv("RLS_PV_RECORDER_CLIENT_CERT_FILE", peer.clientCert)
	t.Setenv("RLS_PV_RECORDER_CLIENT_KEY_FILE", peer.clientKey)
	var rawUpdate bool
	require.NoError(t, readRow(t, apiDB, dialect.Select(goqu.Func("has_table_privilege", "public.property_element", "UPDATE")), &rawUpdate))
	require.False(t, rawUpdate)
	cfg := &common.Config{PolicyEnforcementEnabled: true, ABAC: common.ABACConfig{Enabled: true, PolicyScope: "alpha"}, OIDC: common.OIDCConfig{TrustlistPath: trustPath},
		History: common.HistoryConfig{Mode: "audit", FullSnapshotInterval: 1, AuditIdentityMode: "none"}}
	backend, err := sm.NewSubmodelDatabaseFromPools(apiDB, apiDB, nil, "off")
	require.NoError(t, err)
	backend.SetStrictControl(true)
	closePools, err := backend.OpenProtectedOperations(poolContext, cfg, "submodelrepositoryservice")
	require.NoError(t, err)
	t.Cleanup(closePools)
	verifier, _, err := auth.NewAudienceBoundOIDC(t.Context(), cfg)
	require.NoError(t, err)
	r := chi.NewRouter()
	publisher, err := abacpolicy.NewRepository(apiDB, "alpha", r, "")
	require.NoError(t, err)
	r.Use(common.ConfigMiddleware(cfg), verifier.Middleware, auth.ABACMiddleware(auth.ABACSettings{Enabled: true, ModelProvider: publisher}))
	controller := smcontroller.NewSubmodelRepositoryAPIAPIController(smapi.NewSubmodelRepositoryAPIAPIService(t.Context(), *backend), "", "off")
	guard := common.NewConditionalGuard(cfg)
	for _, route := range controller.Routes() {
		r.Method(route.Method, route.Pattern, guard.Wrap(route.Pattern, backend.ProtectedRoute(route.Method, route.Pattern, route.HandlerFunc)))
	}
	require.NoError(t, publisher.RefreshActiveModel(t.Context()))
	server := httptest.NewServer(r)
	t.Cleanup(server.Close)
	return server
}

func recorderControllerScope(t *testing.T, f *scopeFixture) []scope {
	t.Helper()
	require.NoError(t, f.executeFixture(t.Context(), f.db, "restrict_policy_follower"))
	scopes := f.split()
	scopes[0].Controllers, scopes[0].Readers = []string{f.reader}, nil
	scopes[0].StartupPublisher = f.alpha
	return scopes
}

func openRecorderController(t *testing.T, f *scopeFixture) (context.Context, *sql.DB) {
	t.Helper()
	ctx := common.WithEnforcementDatabaseBinding(t.Context())
	cfg := &common.Config{PolicyEnforcementEnabled: true, Postgres: common.PostgresConfig{DSN: policyProcessDSN(f, f.reader)}}
	db, err := common.OpenPostgresWithSchemaValidation(ctx, cfg, "alpha", common.CURRENT_DATABASE_VERSION)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, (&common.PostgresPools{Writer: db}).Close()) })
	require.NoError(t, common.RequirePolicyFollower(ctx, db, "alpha"))
	return ctx, db
}

func assertRecorderDatabaseHeader(t *testing.T, db *sql.DB, client *http.Client, request func() *http.Request, identity string) {
	t.Helper()
	before := rowCount(t, db, "basyx_enforcement.recorder_receipt")
	for _, values := range [][]string{nil, {strings.Repeat("0", 64)}, {identity, identity}} {
		req := request()
		req.Header.Del(protocol.DatabaseIdentity)
		for _, value := range values {
			req.Header.Add(protocol.DatabaseIdentity, value)
		}
		header := checkRecorderResponse(t, client, req, http.StatusConflict)
		require.Empty(t, header.Get("ETag"))
	}
	require.Equal(t, before, rowCount(t, db, "basyx_enforcement.recorder_receipt"))
}

func assertWrongRecorderDatabase(t *testing.T, recorder *scopeFixture, peer recordingPeer, address, trustPath, bearer string) {
	t.Helper()
	other := newFixture(t)
	seedProtectedMutation(t, other.db)
	require.NoError(t, other.migrate(t, recorderControllerScope(t, other)...))
	publisher, err := abacpolicy.NewRepository(other.service(t, other.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(protectedMutationPolicy), "recorder-other-controller")
	require.NoError(t, err)
	ctx, control := openRecorderController(t, other)
	public := newPublicRecorderAPI(ctx, t, control, peer, address, trustPath)
	before := rowCount(t, recorder.db, "basyx_enforcement.recorder_receipt")
	recordedRevision, ok := testenv.ResourceRevision(t, recorder.db, "submodel", protectedMutationSM)
	require.True(t, ok)
	localRevision, localExists := testenv.ResourceRevision(t, other.db, "submodel", protectedMutationSM)
	operationURL := public.URL + "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value"
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, operationURL, strings.NewReader(`"next"`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	header := checkRecorderResponse(t, public.Client(), req, http.StatusServiceUnavailable)
	require.Empty(t, header.Get("ETag"))
	require.Equal(t, before, rowCount(t, recorder.db, "basyx_enforcement.recorder_receipt"))
	after, ok := testenv.ResourceRevision(t, recorder.db, "submodel", protectedMutationSM)
	require.True(t, ok)
	require.Equal(t, recordedRevision, after)
	localAfter, ok := testenv.ResourceRevision(t, other.db, "submodel", protectedMutationSM)
	require.Equal(t, localExists, ok)
	require.Equal(t, localRevision, localAfter)
}

func checkStoredPostFingerprint(t *testing.T, f *scopeFixture, key []byte) {
	t.Helper()
	actor := f.service(t, f.protected, "alpha")
	sum := sha256.Sum256([]byte(`"next"`))
	digest := hex.EncodeToString(sum[:])
	envelope := map[string]any{"scope": "alpha", "method": "PATCH", "path": "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value",
		"identifier": protectedMutationSM, "elementPath": "Reading", "claims": map[string]string{"sub": "writer"}, "subjectKeys": []string{}, "attemptID": uuid.NewString(),
		"intentHash": digest, "mutationHash": digest, "recordingProfile": "audit-snapshot"}
	begin := func() *sql.Tx {
		tx, err := actor.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		bindReadTestEnvelope(t, tx, key, envelope)
		return tx
	}
	reserve := begin()
	var lease string
	recorderSQL(t, reserve, dialect.From(goqu.Func("basyx_enforcement.recorder_attempt", true)).Select("lease"), &lease)
	require.NoError(t, reserve.Commit())
	tx := begin()
	defer func() { _ = tx.Rollback() }()
	var ignored any
	recorderSQL(t, tx, dialect.Select(goqu.Func("basyx_enforcement.recorder_claim", lease)), &ignored)
	var rev int64
	recorderSQL(t, tx, dialect.From(goqu.Func("basyx_enforcement.patch_property_scalar_value", protectedMutationSM, "Reading", `"next"`)).Select("current_revision"), &rev)
	var raw []byte
	recorderSQL(t, tx, dialect.Select(goqu.Func("basyx_enforcement.recorder_history_snapshot")), &raw)
	var snapshot map[string]any
	require.NoError(t, json.Unmarshal(raw, &snapshot))
	snapshot["idShort"] = "DifferentSnapshot"
	event, err := history.PrepareRecordedSubmodelSnapshot(t.Context(), protectedMutationSM, snapshot, "")
	require.NoError(t, err)
	proof, err := json.Marshal(map[string]any{"snapshot": snapshot, "timestamp": event.Timestamp, "rowHash": event.RowHash, "contentHash": event.ContentHash, "payloadHash": event.PayloadHash, "previousHash": ""})
	require.NoError(t, err)
	query, args, err := dialect.Select(goqu.Func("basyx_enforcement.recorder_append_snapshot", string(proof))).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), query, args...)
	require.ErrorContains(t, err, "ENFORCEMENT-RECORDER-SNAPSHOT")
	require.NoError(t, tx.Rollback())
	require.Equal(t, 0, rowCount(t, f.db, "submodel_history"))
}
