package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"ominull/hub/pkg/diagnostics"
)

func TestDiagnosticListenerCertificates(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()
	srv.hubURL = "https://console.example.invalid:8443"
	srv.SetAgentHubURL("https://agent.example.invalid:9443")
	// Use a DNS-only pair as the operator's agent certificate. The dedicated
	// console issues its own leaf, replacing the files but not the loaded pair.
	if _, err := srv.pki.ServerCertificate([]string{"agent.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(srv.binaryDir, "certs")
	srv.SetTLS(TLSOptions{Listen: ":9443", CertFile: filepath.Join(dir, "server.crt"), KeyFile: filepath.Join(dir, "server.key")})
	srv.SetConsoleTLS(ConsoleTLSOptions{Listen: ":8443", Hostname: "console.example.invalid"})
	if err := store.SetSetting("setup.configuration", `{"tls_mode":"custom"}`); err != nil {
		t.Fatal(err)
	}
	agent, err := srv.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	console, err := srv.consoleTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	srv.tlsServer = &http.Server{TLSConfig: agent}
	srv.consoleTLSServer = &http.Server{TLSConfig: console}
	if got := srv.checkTLS(t.Context()); got.State != diagnostics.Pass {
		t.Fatalf("separate names and certificates: %+v", got)
	}
	srv.consoleTLSServer.TLSConfig = agent
	if got := srv.checkTLS(t.Context()); got.State != diagnostics.Fail || !strings.Contains(got.Evidence, "console.example.invalid") {
		t.Fatalf("wrong console leaf: %+v", got)
	}
	srv.consoleTLSServer.TLSConfig = console
	srv.tlsServer.TLSConfig = console
	if got := srv.checkTLS(t.Context()); got.State != diagnostics.Fail || !strings.Contains(got.Evidence, "agent.example.invalid") {
		t.Fatalf("wrong agent leaf: %+v", got)
	}
}

func TestDiagnosticLocalTransportDNS(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()
	srv.SetAgentHubURL("https://agent.example.invalid")
	srv.SetTLS(TLSOptions{Listen: ":9443", ClientCerts: ClientCertsRequired})
	pair, err := srv.pki.ServerCertificate([]string{"agent.example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewUnstartedServer(srv.deviceOrLegacyMiddleware(srv.handleEvents))
	local.TLS = &tls.Config{Certificates: []tls.Certificate{*pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: srv.pki.ClientCAPool()}
	local.StartTLS()
	defer local.Close()
	srv.tlsServer = &http.Server{Addr: local.Listener.Addr().String(), TLSConfig: local.TLS}
	if got := srv.checkNativeTransport(t.Context()); got.State != diagnostics.Pass {
		t.Fatalf("local dial with advertised name: %+v", got)
	}
	srv.SetAgentHubURL("https://wrong.example.invalid")
	if got := srv.checkNativeTransport(t.Context()); got.State != diagnostics.Fail {
		t.Fatalf("wrong DNS name accepted: %+v", got)
	}

	// The hosted path has a public edge name and a separate local origin.
	if err := store.SetSetting("setup.configuration", `{"network_mode":"cloudflare","cloudflare":true,"agent_url":"https://edge.example.invalid"}`); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(srv.deviceOrLegacyMiddleware(srv.handleEvents))
	origin.TLS, err = srv.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	origin.StartTLS()
	defer origin.Close()
	srv.tlsServer = &http.Server{Addr: origin.Listener.Addr().String(), TLSConfig: origin.TLS}
	if got := srv.checkTLS(t.Context()); got.State != diagnostics.Pass {
		t.Fatalf("tunnel origin certificate: %+v", got)
	}
	if got := srv.checkNativeTransport(t.Context()); got.State != diagnostics.Pass {
		t.Fatalf("tunnel origin transport: %+v", got)
	}
}

func TestDiagnosticBootstrapListener(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()
	pair, err := srv.pki.ServerCertificate([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	// The console and a reverse proxy serve the same installer.
	script := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "#!/bin/bash\n# /api/v1/enrollment/redeem")
	})
	origin := httptest.NewServer(script)
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(handler http.Handler) *httptest.Server {
		ts := httptest.NewUnstartedServer(handler)
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{*pair}}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}
	console, front := serve(script), serve(httputil.NewSingleHostReverseProxy(target))
	srv.SetAgentHubURL(console.URL)
	addr := console.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	for _, bind := range []string{addr, ":" + port, "[::]:" + port, "localhost:" + port} {
		srv.SetConsoleTLS(ConsoleTLSOptions{Listen: bind})
		if got := srv.checkBootstrap(t.Context()); got.State != diagnostics.Fail || !strings.Contains(got.Summary, "console") || srv.refreshPublicURL() {
			t.Errorf("console %s accepted for agent traffic: %+v", bind, got)
		}
	}
	srv.SetAgentHubURL(front.URL)
	// A proxy using the console port on another address is still valid.
	_, port, _ = net.SplitHostPort(front.Listener.Addr().String())
	srv.SetConsoleTLS(ConsoleTLSOptions{Listen: "127.0.0.2:" + port})
	if got := srv.checkBootstrap(t.Context()); got.State != diagnostics.Pass || !srv.refreshPublicURL() {
		t.Errorf("agent origin failed the installer checks: %+v", got)
	}
}
