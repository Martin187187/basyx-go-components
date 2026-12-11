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

// Command policyrecorder serves the private scoped mutation recorder.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/policyrecorder"
)

func main() {
	ctx, stop := signal.NotifyContext(context.TODO(), os.Interrupt, syscall.SIGTERM)
	err := command(ctx, os.Args[1:])
	stop()
	if err != nil {
		slog.ErrorContext(ctx, "private recorder operation failed", "error", err)
		os.Exit(1)
	}
}

func command(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return run(ctx)
	}
	if len(args) == 2 && args[0] == "inspect-evidence" {
		return inspectEvidence(ctx, args[1], os.Stdout)
	}
	return errors.New("RECORDER-COMMAND-USAGE run the private service or inspect-evidence <attempt-uuid>")
}

func run(ctx context.Context) error {
	cfg, err := common.LoadConfig(os.Getenv("BASYX_RECORDER_CONFIG"))
	if err != nil {
		return err
	}
	if !cfg.PolicyEnforcementEnabled || !cfg.ABAC.Enabled || cfg.ReBAC.Enabled || cfg.ABAC.PolicyScope == "" {
		return errors.New("RECORDER-START-POLICY enabled scoped ABAC is required")
	}
	peer, err := url.Parse(os.Getenv("BASYX_RECORDER_PEER_URI"))
	if err != nil || peer.Scheme != "spiffe" || peer.Host == "" || peer.Path == "" || peer.User != nil || peer.RawQuery != "" || peer.Fragment != "" {
		return errors.New("RECORDER-START-PEER one exact workload URI is required")
	}
	tlsConfig, err := transport()
	if err != nil {
		return err
	}
	oidc, issuers, err := auth.NewAudienceBoundOIDC(ctx, cfg)
	if err != nil {
		return err
	}
	if len(issuers) == 0 {
		return errors.New("RECORDER-START-OIDC audience-bound issuer required")
	}
	ctx = common.WithRecorderDatabaseBinding(ctx)
	writer, err := dbpolicy.OpenRecorder(ctx, cfg, "submodelrepositoryservice")
	if err != nil {
		return err
	}
	if writer == nil {
		return errors.New("RECORDER-START-DB dedicated recorder credentials required")
	}
	defer func() { _ = writer.Close() }()
	h, err := policyrecorder.Handler(ctx, cfg, peer.String(), cfg.ABAC.PolicyScope, oidc, writer)
	if err != nil {
		return err
	}
	return serve(ctx, tlsConfig, h)
}

func transport() (*tls.Config, error) {
	ca, err := os.ReadFile(os.Getenv("BASYX_RECORDER_CLIENT_CA")) // #nosec G703 -- The private trust bundle is selected by deployment configuration.
	if err != nil {
		return nil, fmt.Errorf("RECORDER-TLS-CA: %w", err)
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(ca) {
		return nil, errors.New("RECORDER-TLS-TRUST invalid workload CA")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("BASYX_RECORDER_CERT"), os.Getenv("BASYX_RECORDER_KEY"))
	if err != nil {
		return nil, fmt.Errorf("RECORDER-TLS-KEYPAIR: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trust, Certificates: []tls.Certificate{cert}}, nil
}

func serve(ctx context.Context, tlsConfig *tls.Config, h http.Handler) error {
	address := os.Getenv("BASYX_RECORDER_LISTEN")
	if address == "" {
		return errors.New("RECORDER-START-LISTEN explicit private listener required")
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("RECORDER-START-LISTEN: %w", err)
	}
	defer func() { _ = ln.Close() }()
	s := &http.Server{Handler: h, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() {
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(grace)
	})
	defer stop()
	slog.InfoContext(ctx, "private recorder listening", "address", ln.Addr().String())
	err = s.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
