package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"ominull/hub/pkg/pki"
	"ominull/hub/pkg/storage"
)

func setupTestServer(t *testing.T) (*Server, *storage.Store) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test.db")
	store, err := storage.New(dbPath)
	if err != nil {
		t.Fatalf("Storage init failed: %v", err)
	}

	// Create test tenant
	store.CreateTenant(storage.Tenant{
		ID:        "t-01",
		Name:      "Test Tenant",
		APIKey:    "mock_tenant_token",
		CreatedAt: time.Now().UTC(),
	})
	srv := newTestServer(t, store, "mock_admin_token", tempDir, "http://10.0.0.57:9999", "1.1.0")
	return srv, store
}

func TestBootstrapGenerators(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	// Public bootstrap routes contain no credential. They only provide a generic
	// script that asks for a body-only enrollment code.
	for _, path := range []string{"/bootstrap.ps1", "/bootstrap.sh"} {
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d: %s", path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "/api/v1/enrollment/redeem") {
			t.Errorf("%s: generic script has no body-only enrollment call", path)
		}
		if strings.Contains(w.Body.String(), " -k ") || !strings.Contains(w.Body.String(), base64.StdEncoding.EncodeToString(srv.pki.GetCAPEM())) {
			t.Errorf("%s: installer must carry the public hub CA and verify the first download", path)
		}
		if strings.Contains(w.Body.String(), "mock_admin_token") || strings.Contains(w.Body.String(), "mock_tenant_token") {
			t.Errorf("%s: generic bootstrap contains a static hub credential", path)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control=%q", path, got)
		}
		bad := httptest.NewRecorder()
		srv.Handler().ServeHTTP(bad, httptest.NewRequest("GET", path+"?key=mock_tenant_token", nil))
		if bad.Code != http.StatusBadRequest {
			t.Errorf("%s: credential in URL returned %d, want 400", path, bad.Code)
		}
	}

	// An administrator can render a script with a one-use code. It still has no
	// admin key, tenant key, service token, or URL credential.
	srv.SetAgentHubURL("https://10.0.0.57:9443")

	for _, tc := range []struct {
		name string
		path string
		want []string
	}{
		{
			name: "powershell",
			path: "/bootstrap.ps1",
			want: []string{
				base64.StdEncoding.EncodeToString(srv.pki.GetCAPEM()),
				"role_tag=$($bundle.role_tag)",
				"location_id=$($bundle.location_id)",
				`$Package = "ominull-agent-windows-$Version.msi"`,
				"msiexec.exe",
				"/qn",
				"/api/v1/enrollment/redeem",
				"ECDsaCng",
				"--configure-stdin",
				"Start-Service -Name ominulld",
			},
		},
		{
			name: "bash",
			path: "/bootstrap.sh",
			want: []string{
				`PACKAGE="ominull-agent_${VERSION}_amd64.deb"`,
				"dpkg -i",
				base64.StdEncoding.EncodeToString(srv.pki.GetCAPEM()),
				"json_field role_tag",
				"json_field location_id",
				"/api/v1/enrollment/redeem",
				"--configure-stdin",
				"systemctl --no-ask-password restart ominull-agent.service",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/enrolment/script", strings.NewReader(`{"platform":"`+map[string]string{"/bootstrap.ps1": "windows", "/bootstrap.sh": "linux"}[tc.path]+`","one_liner":true}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-API-Key", "mock_admin_token")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			body := w.Body.String()
			if strings.Contains(body, "mock_admin_token") {
				t.Errorf("bootstrap script carries the hub admin key onto the endpoint:\n%s", body)
			}
			var rendered map[string]interface{}
			if err := json.Unmarshal(w.Body.Bytes(), &rendered); err != nil {
				t.Fatalf("rendered installer response is not JSON: %v", err)
			}
			script, _ := rendered["script"].(string)
			if !strings.Contains(body, "one_") {
				t.Errorf("rendered response has no one-use enrollment code:\n%s", body)
			}
			if strings.Contains(script, "X-Enrollment-Token") || strings.Contains(script, "CF-Access-Client") {
				t.Errorf("rendered script contains retired credential path:\n%s", script)
			}
			for _, want := range tc.want {
				if !strings.Contains(script, want) {
					t.Errorf("bootstrap script is missing %q:\n%s", want, script)
				}
			}
			// Bootstrap only installs the native package and configures it through
			// stdin; it never creates a service or downloads a raw binary.
			switch tc.name {
			case "bash":
				if strings.Contains(script, "cat << UNIT") || strings.Contains(script, "download/ominulld") {
					t.Errorf("linux bootstrap owns a service or raw binary path:\n%s", script)
				}
			case "powershell":
				if strings.Contains(script, "download/ominulld.exe") || strings.Contains(script, "sc.exe create") {
					t.Errorf("windows bootstrap owns a raw binary or service path:\n%s", script)
				}
			}
		})
	}
}

func TestRemovedFeatureRoutesReturnNotFoundThroughRealMux(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	for _, path := range []string{
		"/api/v1/copilot",
		"/api/v1/chat",
		"/api/v1/rules",
		"/api/v1/policy-groups",
		"/api/v1/inference",
		"/ws",
		"/api/v1/deployer/push",
		"/api/v1/deployer/status",
		"/bootstrap-macos.sh",
		"/download/ominull-agent-macos-1.7.16.pkg",
		"/download/ominull-agent-windows-1.7.16.tar.gz",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("retired route %s returned %d, want 404", path, w.Code)
		}
	}
}

// TestHubTLSListenerPinsToItsOwnCA is the transport half of the same guarantee:
// the hub serves a certificate its own CA signed, so an agent that pins that CA
// connects and an agent holding any other CA is refused rather than quietly
// talking to whoever answered.
func TestHubTLSListenerPinsToItsOwnCA(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0"})
	tlsCfg, err := srv.tlsConfig()
	if err != nil {
		t.Fatalf("tlsConfig failed: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pki/ca.crt", srv.handlePKICACert)
	mux.HandleFunc("/bootstrap.sh", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "/api/v1/enrollment/redeem") })
	go func() { _ = http.Serve(ln, mux) }()

	url := "https://" + ln.Addr().String() + "/api/v1/pki/ca.crt"

	scriptURL := "https://" + ln.Addr().String() + "/bootstrap.sh"
	if probe := srv.publicScriptProbe(t.Context(), scriptURL); !probe.installer {
		t.Fatalf("self-issued installer check failed: %v", probe.err)
	}
	untrusted := httptest.NewTLSServer(mux)
	defer untrusted.Close()
	if probe := srv.publicScriptProbe(t.Context(), untrusted.URL+"/bootstrap.sh"); probe.err == nil {
		t.Fatal("installer check accepted an unrelated CA")
	}

	// 1. The hub's own CA verifies the hub. This is what every agent does.
	hubCA := x509.NewCertPool()
	if !hubCA.AppendCertsFromPEM(srv.pki.GetCAPEM()) {
		t.Fatalf("hub CA PEM did not parse")
	}
	resp, err := tlsClient(hubCA).Get(url)
	if err != nil {
		t.Fatalf("an agent pinning the hub CA should reach the hub, got: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(bytes.TrimSpace(body), bytes.TrimSpace(srv.pki.GetCAPEM())) {
		t.Errorf("the hub served a CA that is not the one signing its own certificate")
	}

	// 2. A different CA does not. An agent given the wrong anchor has to fail
	// here and not fall through to an unverified connection.
	otherPKI, err := pki.New(t.TempDir())
	if err != nil {
		t.Fatalf("second PKI failed: %v", err)
	}
	otherCA := x509.NewCertPool()
	otherCA.AppendCertsFromPEM(otherPKI.GetCAPEM())
	if _, err := tlsClient(otherCA).Get(url); err == nil {
		t.Fatalf("an agent holding the wrong CA reached the hub anyway")
	}

	// 3. And neither does trusting nothing at all.
	if _, err := tlsClient(x509.NewCertPool()).Get(url); err == nil {
		t.Fatalf("an agent trusting no CA reached the hub anyway")
	}
}

func tlsClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
}

func TestMultiTenantAPIAuth(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	// 1. Unauthorized request (No API Key)
	req := httptest.NewRequest("GET", "/api/v1/endpoints", nil)
	w := httptest.NewRecorder()
	srv.authMiddleware(srv.handleEndpoints)(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for missing API key, got %d", w.Code)
	}

	// 2. Admin Request
	req = httptest.NewRequest("GET", "/api/v1/endpoints", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleEndpoints)(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200 OK for admin API key, got %d", w.Code)
	}

	// 3. Ingesting Telemetry Events via Tenant Key
	eventPayload := []storage.Event{
		{
			Layer:       "CONNECT_V4",
			Action:      "BLOCK",
			Direction:   "OUTBOUND",
			Protocol:    6,
			SrcIP:       "10.0.0.5",
			DstIP:       "203.0.113.55",
			SrcPort:     12345,
			DstPort:     443,
			ProcessPath: "C:\\Windows\\System32\\cmd.exe",
			ProcessID:   999,
		},
	}
	data, _ := json.Marshal(eventPayload)

	req = httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(data))
	req.Header.Set("X-API-Key", "mock_tenant_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.Header.Get("X-Tenant-ID")
		var evs []storage.Event
		json.NewDecoder(r.Body).Decode(&evs)
		for i := range evs {
			evs[i].TenantID = tenantID
			evs[i].EndpointID = "ep-test"
			evs[i].Timestamp = time.Now().UTC()
		}
		store.InsertEventsBatch(evs)
		w.WriteHeader(http.StatusOK)
	})(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200 for event insertion, got %d", w.Code)
	}

	// 4. Query Events
	req = httptest.NewRequest("GET", "/api/v1/events", nil)
	req.Header.Set("X-API-Key", "mock_tenant_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleEvents)(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200 for querying events, got %d", w.Code)
	}

	var results []storage.Event
	json.NewDecoder(w.Body).Decode(&results)
	if len(results) != 1 || results[0].Action != "BLOCK" {
		t.Errorf("Expected 1 blocked event, got %v", results)
	}
}

func TestCompareVersions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
	}{
		{"1.1.0", "1.1.0", 0},
		{"1.1.0", "1.2.0", -1},
		{"1.2.0", "1.1.0", 1},
		{"1.1.0", "1.1.1", -1},
		{"2.0.0", "1.9.9", 1},
		{"v1.1.0", "1.1.0", 0},
		// Endpoints decorate the version with their enforcement engine.
		{"1.1.0 (WFP Callout)", "1.1.0", 0},
		{"1.1.0 (linux-socket-v1)", "1.2.0", -1},
		{"1.2.0 (windows-socket-v1)", "1.1.0 (linux-socket-v1)", 1},
		// Short and empty forms fall back to zeroes rather than erroring.
		{"1.1", "1.1.0", 0},
		{"", "1.1.0", -1},
		{"1.1.0", "", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// seedEndpoint registers an endpoint reporting a specific agent version.
func seedEndpoint(t *testing.T, store *storage.Store, id, osName, version string) {
	t.Helper()
	if err := store.UpsertEndpoint(storage.Endpoint{
		ID:            id,
		TenantID:      "default",
		Hostname:      id,
		OS:            osName,
		IP:            "10.0.4.20",
		DriverVersion: version,
		Status:        "online",
		LastSeenAt:    time.Now().UTC(),
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seeding endpoint %s failed: %v", id, err)
	}
}

// seedSignedRelease puts a package and its digest and signature sidecars in the
// hub's binary directory. The hub only checks that they are present - agents do
// the cryptography - so the contents here stand in for a real release.
func seedSignedRelease(t *testing.T, dir, name string) {
	t.Helper()
	body := []byte("package-bytes-for-" + name)
	sum := sha256.Sum256(body)
	for suffix, content := range map[string][]byte{
		"":        body,
		".sha256": []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n"),
		".sig":    []byte("detached-signature"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name+suffix), content, 0o644); err != nil {
			t.Fatalf("seeding %s%s: %v", name, suffix, err)
		}
	}
}

// seedEndpointWithCapability registers an endpoint that reports what package
// format it can install for itself.
func seedEndpointWithCapability(t *testing.T, store *storage.Store, id, osName, version, capability string) {
	t.Helper()
	if err := store.UpsertEndpoint(storage.Endpoint{
		ID:               id,
		TenantID:         "default",
		Hostname:         id,
		OS:               osName,
		IP:               "10.0.4.21",
		DriverVersion:    version,
		UpdateCapability: capability,
		Status:           "online",
		LastSeenAt:       time.Now().UTC(),
		CreatedAt:        time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seeding endpoint %s failed: %v", id, err)
	}
}

// An endpoint is offered a package because it said it can install one, not
// because its OS string looked a certain way. That string is a display label -
// v1.2.0 changed the Windows one - so matching on it was one release away from
// misrouting a fleet-wide update.
func TestUpdatePackageFollowsReportedCapability(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		capability string
		osName     string
		wantPkg    string
		wantOK     bool
	}{
		{"linux agents update over root access", "deb", "Linux 6.8.0-40-generic", "", false},
		{"reported legacy exe", "exe", "Windows 11 Enterprise LTSC 2024 24H2 (x86_64)", "", false},
		{"reported native msi", "msi", "Windows 11 Enterprise LTSC 2024 24H2 (x86_64)", "windows-native", true},
		{"capability outranks a misleading OS string", "msi", "Linux 6.8.0-40-generic", "windows-native", true},
		{"explicit none is offered nothing", "none", "Linux 6.8.0-40-generic", "", false},
		{"unknown capability is offered nothing", "msix", "Windows 11", "", false},
		{"legacy linux agent needs native migration", "", "Linux 6.8.0-40-generic", "", false},
		{"legacy windows agent needs native migration", "", "Windows 11 Enterprise (x86_64)", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pkg, ok := updatePackageFor(c.capability)
			if ok != c.wantOK || pkg != c.wantPkg {
				t.Errorf("updatePackageFor(%q) = (%q, %v), want (%q, %v)",
					c.capability, pkg, ok, c.wantPkg, c.wantOK)
			}
		})
	}
}

// The hub must never advertise a release it cannot prove is genuine. Agents
// verify against a key compiled into them and would refuse it anyway, so an
// unsigned release has to surface as one clear answer here rather than as a
// failed install on every endpoint.
func TestUnsignedReleaseIsNeverOffered(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	seedEndpointWithCapability(t, store, "linux-web-01", "Windows 11", "1.0.0", "msi")
	req := httptest.NewRequest("POST", "/api/v1/events", nil)

	// 1. Nothing on disk at all.
	if _, ok := srv.agentUpdateDescriptor(req, "1.1.0", "windows-native"); ok {
		t.Error("Expected no descriptor when the package is not on the hub")
	}

	// 2. The package alone is not enough.
	name := "ominull-agent-windows-1.1.0.msi"
	if err := os.WriteFile(filepath.Join(srv.binaryDir, name), []byte("package"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.agentUpdateDescriptor(req, "1.1.0", "windows-native"); ok {
		t.Error("Expected no descriptor for a package with no digest or signature")
	}

	// 3. A digest without a signature is still refused: a digest served by the
	//    same host that serves the package proves nothing about who built it.
	if err := os.WriteFile(filepath.Join(srv.binaryDir, name+".sha256"),
		[]byte(strings.Repeat("a", 64)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.agentUpdateDescriptor(req, "1.1.0", "windows-native"); ok {
		t.Error("Expected no descriptor for a package with a digest but no signature")
	}

	// 4. An operator push reports the missing signature instead of queueing a
	//    job that could never complete.
	body, _ := json.Marshal(map[string]interface{}{"all": true})
	pushReq := httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(body))
	pushReq.Header.Set("X-API-Key", "mock_admin_token")
	w := httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentsUpdate)(w, pushReq)
	var push struct {
		Scheduled   []map[string]string `json:"scheduled"`
		Unsupported []map[string]string `json:"unsupported"`
	}
	json.NewDecoder(w.Body).Decode(&push)
	if len(push.Scheduled) != 0 {
		t.Errorf("Expected nothing scheduled for an unsigned release, got %v", push.Scheduled)
	}
	if len(push.Unsupported) != 1 || !strings.Contains(push.Unsupported[0]["reason"], "no signed") {
		t.Errorf("Expected the unsigned release named as the reason, got %v", push.Unsupported)
	}

	// 5. With the signature in place the release is offered, and it carries
	//    everything an agent needs to verify it.
	if err := os.WriteFile(filepath.Join(srv.binaryDir, name+".sig"), []byte("sig"), 0o644); err != nil {
		t.Fatal(err)
	}
	desc, ok := srv.agentUpdateDescriptor(req, "1.1.0", "windows-native")
	if !ok {
		t.Fatal("Expected a descriptor once the package is signed")
	}
	for _, key := range []string{"version", "package", "url", "signature", "sha256"} {
		if desc[key] == "" {
			t.Errorf("Descriptor is missing %q: %v", key, desc)
		}
	}
	if !strings.HasSuffix(desc["signature"], ".msi.sig") {
		t.Errorf("Expected the signature URL to point at the .sig sidecar, got %q", desc["signature"])
	}
}

func TestAgentConfigReportsUpdateAvailability(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	seedEndpointWithCapability(t, store, "linux-web-01", "Windows 11", "1.0.0", "msi")

	// 1. Unknown endpoints are rejected rather than handed a package URL.
	req := httptest.NewRequest("GET", "/api/v1/agent/config?endpoint_id=ghost", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w := httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentConfig)(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 for unregistered endpoint, got %d", w.Code)
	}

	// 2. A missing endpoint_id is a client error.
	req = httptest.NewRequest("GET", "/api/v1/agent/config", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentConfig)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 without endpoint_id, got %d", w.Code)
	}

	// 3. An explicitly queued endpoint is offered the .msi package.
	// Bundle availability alone no longer authorizes installation.
	if err := store.RequestAgentUpdate("linux-web-01", "1.1.0"); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/api/v1/agent/config?endpoint_id=linux-web-01", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentConfig)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for agent config, got %d (%s)", w.Code, w.Body.String())
	}
	var cfg map[string]interface{}
	json.NewDecoder(w.Body).Decode(&cfg)
	if cfg["update_available"] != true {
		t.Errorf("Expected update_available=true for a 1.0.0 agent, got %v", cfg)
	}
	if cfg["latest_version"] != "1.1.0" {
		t.Errorf("Expected latest_version=1.1.0, got %v", cfg["latest_version"])
	}
	wantURL := "http://10.0.0.57:9999/download/ominull-agent-windows-1.1.0.msi"
	if cfg["update_url"] != wantURL {
		t.Errorf("Expected update_url %q, got %v", wantURL, cfg["update_url"])
	}

	// 4. An up-to-date endpoint is offered nothing.
	seedEndpoint(t, store, "linux-web-02", "Linux 6.8.0-40-generic", "1.1.0 (linux-socket-v1)")
	req = httptest.NewRequest("GET", "/api/v1/agent/config?endpoint_id=linux-web-02", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentConfig)(w, req)
	cfg = map[string]interface{}{}
	json.NewDecoder(w.Body).Decode(&cfg)
	if cfg["update_available"] != false {
		t.Errorf("Expected update_available=false for a current agent, got %v", cfg)
	}
	if _, present := cfg["update_url"]; present {
		t.Errorf("Expected no update_url for a current agent, got %v", cfg["update_url"])
	}
}

func TestAgentsUpdateSchedulingAndStatus(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	seedSignedRelease(t, srv.binaryDir, "ominull-agent-windows-1.1.0.msi")
	seedEndpointWithCapability(t, store, "linux-web-01", "Windows 11", "1.0.0", "msi")
	seedEndpoint(t, store, "win-exec-01", "Windows 11 Enterprise (x86_64)", "1.0.0")
	seedEndpoint(t, store, "linux-web-02", "Linux 6.8.0-40-generic", "1.1.0 (linux-socket-v1)")

	// 1. Tenant keys must not be able to push fleet-wide agent updates.
	body, _ := json.Marshal(map[string]interface{}{"all": true})
	req := httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(body))
	req.Header.Set("X-API-Key", "mock_tenant_token")
	w := httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentsUpdate)(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("Expected 403 for a tenant-scoped update push, got %d", w.Code)
	}

	// 2. Downgrades below the hub's own bundle are refused.
	body, _ = json.Marshal(map[string]interface{}{"all": true, "version": "1.0.0"})
	req = httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(body))
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentsUpdate)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for a downgrade request, got %d", w.Code)
	}

	// 3. An admin push schedules endpoints that can install the package and
	//    flags the rest as requiring native package migration. The Windows
	//    endpoint here reports no capability, so it is correctly left out.
	body, _ = json.Marshal(map[string]interface{}{"all": true})
	req = httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(body))
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentsUpdate)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for agent update push, got %d (%s)", w.Code, w.Body.String())
	}
	var push struct {
		DesiredVersion string              `json:"desired_version"`
		Scheduled      []map[string]string `json:"scheduled"`
		Unsupported    []map[string]string `json:"unsupported"`
	}
	json.NewDecoder(w.Body).Decode(&push)
	if push.DesiredVersion != "1.1.0" {
		t.Errorf("Expected desired_version 1.1.0, got %q", push.DesiredVersion)
	}
	if len(push.Scheduled) != 1 || push.Scheduled[0]["endpoint_id"] != "linux-web-01" {
		t.Errorf("Expected only the outdated Linux endpoint scheduled, got %v", push.Scheduled)
	}
	if len(push.Unsupported) != 1 || push.Unsupported[0]["endpoint_id"] != "win-exec-01" {
		t.Errorf("Expected the Windows endpoint reported as unsupported, got %v", push.Unsupported)
	}

	// 4. Status reports both outdated endpoints and the queued job.
	req = httptest.NewRequest("GET", "/api/v1/agents/update-status", nil)
	req.Header.Set("X-API-Key", "mock_admin_token")
	w = httptest.NewRecorder()
	srv.authMiddleware(srv.handleAgentsUpdateStatus)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for update status, got %d", w.Code)
	}
	var status struct {
		LatestVersion string                   `json:"latest_version"`
		Outdated      []map[string]string      `json:"outdated"`
		Pending       []storage.AgentUpdateJob `json:"pending"`
	}
	json.NewDecoder(w.Body).Decode(&status)
	if status.LatestVersion != "1.1.0" {
		t.Errorf("Expected latest_version 1.1.0, got %q", status.LatestVersion)
	}
	if len(status.Outdated) != 2 {
		t.Errorf("Expected 2 outdated endpoints, got %v", status.Outdated)
	}
	if len(status.Pending) != 1 || status.Pending[0].EndpointID != "linux-web-01" {
		t.Errorf("Expected 1 pending job for linux-web-01, got %v", status.Pending)
	}
}

func TestTelemetryCarriesAndRetiresAgentUpdate(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	seedSignedRelease(t, srv.binaryDir, "ominull-agent-windows-1.1.0.msi")
	seedEndpoint(t, store, "linux-web-01", "Linux 6.8.0-40-generic", "1.0.0")
	if err := store.RequestAgentUpdate("linux-web-01", "1.1.0"); err != nil {
		t.Fatalf("queueing update failed: %v", err)
	}

	postTelemetry := func(version string) map[string]interface{} {
		t.Helper()
		batch, _ := json.Marshal(map[string]interface{}{
			"type":              "telemetry",
			"endpoint_id":       "linux-web-01",
			"hostname":          "linux-web-01",
			"os":                "Linux 6.8.0-40-generic",
			"ip":                "10.0.4.20",
			"driver_version":    version,
			"update_capability": "msi",
			"events":            []storage.Event{},
		})
		req := httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(batch))
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.authMiddleware(srv.handleEvents)(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("Expected 200 for telemetry post, got %d (%s)", w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		json.NewDecoder(w.Body).Decode(&resp)
		return resp
	}

	// 1. An outdated agent is handed the package URL on its own telemetry heartbeat.
	resp := postTelemetry("1.0.0")
	update, ok := resp["agent_update"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected agent_update in the telemetry response, got %v", resp)
	}
	if update["version"] != "1.1.0" || update["package"] != "windows-native" {
		t.Errorf("Unexpected agent_update payload: %v", update)
	}
	// The descriptor has to carry proof, not just a URL. An agent that is only
	// told where to fetch from has no way to tell a genuine release from
	// whatever an attacker on the path substituted for it.
	if update["sha256"] == nil || update["signature"] == nil {
		t.Errorf("Expected the descriptor to carry a digest and signature URL, got %v", update)
	}

	// 2. The job stays pending until the agent reports the new version.
	if pending, _ := store.ListPendingAgentUpdates(); len(pending) != 1 {
		t.Errorf("Expected the update job to stay pending, got %v", pending)
	}

	// 3. Reporting the target version closes the job and stops the offer.
	resp = postTelemetry("1.1.0 (linux-socket-v1)")
	if _, present := resp["agent_update"]; present {
		t.Errorf("Expected no agent_update once current, got %v", resp["agent_update"])
	}
	pending, _ := store.ListPendingAgentUpdates()
	if len(pending) != 0 {
		t.Errorf("Expected the update job to be retired, got %v", pending)
	}
	job, _ := store.GetAgentUpdateJob("linux-web-01")
	if job == nil || job.CompletedAt == nil {
		t.Errorf("Expected a completed_at timestamp on the retired job, got %v", job)
	}
}

func TestEndpointOrderIsStableAcrossHeartbeats(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	// Enrol out of alphabetical order so a correct sort is observable.
	for _, name := range []string{"zulu-host", "alpha-host", "mike-host"} {
		seedEndpoint(t, store, "ep-"+name, "Linux 6.8.0-40-generic", "1.1.0")
		if err := store.UpsertEndpoint(storage.Endpoint{
			ID: "ep-" + name, TenantID: "default", Hostname: name,
			OS: "Linux 6.8.0-40-generic", IP: "10.0.4.20", DriverVersion: "1.1.0",
			Status: "online", LastSeenAt: time.Now().UTC(), CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("seeding %s failed: %v", name, err)
		}
	}

	order := func() []string {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/v1/endpoints", nil)
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.authMiddleware(srv.handleEndpoints)(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("Expected 200 listing endpoints, got %d", w.Code)
		}
		var eps []storage.Endpoint
		json.NewDecoder(w.Body).Decode(&eps)
		names := make([]string, 0, len(eps))
		for _, ep := range eps {
			names = append(names, ep.Hostname)
		}
		return names
	}

	want := []string{"alpha-host", "mike-host", "zulu-host"}
	if got := order(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Expected hostname order %v, got %v", want, got)
	}

	// A heartbeat from the alphabetically-first host must not move it to the top or
	// bottom of the list: rows that reshuffle under the operator make an isolate click
	// land on whichever machine slid into that row.
	if err := store.UpsertEndpoint(storage.Endpoint{
		ID: "ep-zulu-host", TenantID: "default", Hostname: "zulu-host",
		OS: "Linux 6.8.0-40-generic", IP: "10.0.4.20", DriverVersion: "1.1.0",
		Status: "online", LastSeenAt: time.Now().UTC().Add(time.Minute), CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("heartbeat upsert failed: %v", err)
	}
	if got := order(); !reflect.DeepEqual(got, want) {
		t.Errorf("Order changed after a heartbeat: expected %v, got %v", want, got)
	}
}

// The retained agents have always reported a hardware address, but the
// telemetry struct had no field for it, so encoding/json dropped it on the
// floor and every agented asset fell back to address-plus-subnet identity.
// That defeats the point of keying on the MAC: the whole reason to do so is
// that a host keeps its identity when its lease changes.
func TestTelemetryMACReachesAssetIdentity(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	post := func(ip string) {
		t.Helper()
		batch, _ := json.Marshal(map[string]interface{}{
			"type":           "telemetry",
			"endpoint_id":    "linux-web-01",
			"hostname":       "linux-web-01",
			"os":             "Debian 12",
			"ip":             ip,
			"mac":            "00:1A:2B:3C:4D:5E",
			"driver_version": "1.2.0",
			"events":         []storage.Event{},
		})
		req := httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(batch))
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.authMiddleware(srv.handleEvents)(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("telemetry post returned %d (%s)", w.Code, w.Body.String())
		}
	}

	post("10.0.4.20")

	assets, err := store.ListAssets("")
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("expected one asset, got %d", len(assets))
	}
	if assets[0].MAC != "00:1a:2b:3c:4d:5e" {
		t.Errorf("the reported MAC never reached the asset: %q", assets[0].MAC)
	}
	if assets[0].IdentityKind != "mac" {
		t.Errorf("identity did not key on the hardware address: kind=%q value=%q",
			assets[0].IdentityKind, assets[0].IdentityValue)
	}

	// The point of hardware identity: a new lease is the same machine.
	post("10.0.4.77")

	assets, err = store.ListAssets("")
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("a DHCP lease change forked the host into %d assets", len(assets))
	}
	if assets[0].IP != "10.0.4.77" {
		t.Errorf("asset did not follow the endpoint to its new address: %q", assets[0].IP)
	}
}

// mtlsListener serves the routes an agent uses over a TLS listener configured
// exactly as Start would configure it, so the handshake being tested is the
// real one and not a synthesized r.TLS.
func mtlsListener(t *testing.T, srv *Server) string {
	t.Helper()
	tlsCfg, err := srv.tlsConfig()
	if err != nil {
		t.Fatalf("tlsConfig failed: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/events", srv.deviceOrLegacyMiddleware(srv.handleEvents))
	mux.HandleFunc("/api/v1/agent/config", srv.deviceOrLegacyMiddleware(srv.handleAgentConfig))
	go func() { _ = http.Serve(ln, mux) }()
	return "https://" + ln.Addr().String()
}

// agentClient dials the hub the way an enrolled agent does: pinned to the hub's
// CA, presenting the certificate it was issued. A nil cert is the endpoint that
// has not enrolled an identity yet.
func agentClient(t *testing.T, srv *Server, cert *tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(srv.pki.GetCAPEM()) {
		t.Fatalf("hub CA PEM did not parse")
	}
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func issueAgentCert(t *testing.T, m *pki.Manager, endpointID string) *tls.Certificate {
	t.Helper()
	bundle, err := m.IssueClientCert(endpointID, "10.0.0.9")
	if err != nil {
		t.Fatalf("IssueClientCert(%q) failed: %v", endpointID, err)
	}
	cert, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		t.Fatalf("the bundle issued for %q is not a usable key pair: %v", endpointID, err)
	}
	return &cert
}

// testCredentials holds the device credential each test server issued per
// endpoint, keyed by the store, so a test can speak as a named endpoint.
var testCredentials sync.Map

func issueTestCredential(t *testing.T, store *storage.Store, endpointID string) string {
	t.Helper()
	key := fmt.Sprintf("%p/%s", store, endpointID)
	if v, ok := testCredentials.Load(key); ok {
		return v.(string)
	}
	if ep, err := store.GetEndpoint(endpointID); err != nil || ep == nil {
		if err := store.UpsertEndpoint(storage.Endpoint{ID: endpointID, TenantID: "t-01", Hostname: "h", OS: "Linux"}); err != nil {
			t.Fatalf("create endpoint %s: %v", endpointID, err)
		}
	}
	credential, _, err := store.IssueDeviceCredential(endpointID)
	if err != nil {
		t.Fatalf("issue device credential for %s: %v", endpointID, err)
	}
	testCredentials.Store(key, credential)
	return credential
}

// postTelemetryAs reports as endpointID with that endpoint's own device
// credential, through the server the client was built for.
func postTelemetryAs(t *testing.T, srv *Server, c *http.Client, base, endpointID string, extra map[string]string) (int, error) {
	t.Helper()
	body := []byte(`{"type":"telemetry","endpoint_id":"` + endpointID + `","hostname":"h","os":"Linux","events":[]}`)
	req, err := http.NewRequest("POST", base+"/api/v1/events", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set(deviceCredentialHeader, issueTestCredential(t, srv.store, endpointID))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// A certificate is a second proof on top of the device credential: it must
// name the same endpoint, so holding another host's credential is not enough
// to report as - or read the update descriptor of - a host you are not.
func TestClientCertificateBindsARequestToOneEndpoint(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0"})
	base := mtlsListener(t, srv)

	own := issueAgentCert(t, srv.pki, "linux-alpha")
	client := agentClient(t, srv, own)

	// 1. Reporting as itself is what the certificate is for.
	if code, err := postTelemetryAs(t, srv, client, base, "linux-alpha", nil); err != nil || code != http.StatusOK {
		t.Fatalf("an endpoint reporting under its own certificate got %d (err %v); want 200", code, err)
	}

	// 2. Reporting as a different host is refused, even holding that host's
	// credential and a valid certificate. This is the impersonation the binding exists to stop.
	code, err := postTelemetryAs(t, srv, client, base, "linux-beta", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if code != http.StatusForbidden {
		t.Errorf("an endpoint reported as another host and got %d; want 403", code)
	}

	// 3. The same binding covers the update descriptor, which would otherwise
	// tell any key holder which release a named host is about to install.
	req, _ := http.NewRequest("GET", base+"/api/v1/agent/config?endpoint_id=linux-beta", nil)
	req.Header.Set(deviceCredentialHeader, issueTestCredential(t, store, "linux-alpha"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("agent/config request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("agent/config for another endpoint returned %d; want 403", resp.StatusCode)
	}

	// 4. The identity comes from the handshake and not from a header. A caller
	// that sets X-Client-CN by hand must not be able to name itself: the
	// middleware strips it, so this is a request with no certificate at all,
	// which optional mode lets through on the credential alone.
	plain := agentClient(t, srv, nil)
	if code, err := postTelemetryAs(t, srv, plain, base, "linux-beta", map[string]string{"X-Client-CN": "linux-alpha"}); err != nil || code != http.StatusOK {
		t.Fatalf("an endpoint without a certificate got %d (err %v); want 200 with certificates optional", code, err)
	}
	if code, err := postTelemetryAs(t, srv, plain, base, "linux-alpha", map[string]string{"X-Client-CN": "linux-alpha"}); err != nil || code != http.StatusOK {
		t.Fatalf("a forged X-Client-CN changed the outcome: got %d (err %v)", code, err)
	}
}

// A certificate is only an identity if the hub decides who may mint one. These
// are the two ways that could fail: trusting an anchor that is not the hub's,
// and letting an endpoint with no certificate through after certificates were
// made mandatory.
func TestClientCertificateFromAnotherCAIsRefused(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0"})
	base := mtlsListener(t, srv)

	// A second PKI stands in for any other authority - a public one, or an
	// attacker's own. It can mint a certificate naming any endpoint it likes;
	// what it cannot do is get that certificate accepted here.
	otherPKI, err := pki.New(t.TempDir())
	if err != nil {
		t.Fatalf("second PKI failed: %v", err)
	}
	forged := issueAgentCert(t, otherPKI, "linux-alpha")
	if _, err := postTelemetryAs(t, srv, agentClient(t, srv, forged), base, "linux-alpha", nil); err == nil {
		t.Fatalf("a certificate from a foreign CA was accepted")
	}

	srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0", ClientCerts: ClientCertsRequired})
	strict := mtlsListener(t, srv)
	if code, err := postTelemetryAs(t, srv, agentClient(t, srv, nil), strict, "linux-alpha", nil); err != nil || code != http.StatusForbidden {
		t.Fatalf("--client-certs required let an endpoint with no certificate through: code %d, err %v", code, err)
	}
	own := issueAgentCert(t, srv.pki, "linux-alpha")
	if code, err := postTelemetryAs(t, srv, agentClient(t, srv, own), strict, "linux-alpha", nil); err != nil || code != http.StatusOK {
		t.Fatalf("an enrolled endpoint got %d (err %v) from a hub requiring certificates; want 200", code, err)
	}
}

// The Windows agent cannot use the PEM pair: WinHTTP wants a certificate
// context that already has its key attached, and PFXImportCertStore is the only
// way to build one from a file. So the bundle has to carry a PKCS#12 archive,
// and it has to hold the same identity as the PEM beside it.
func TestClientBundleCarriesAPKCS12ArchiveForWindows(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	bundle, err := srv.pki.IssueClientCert("win11-alpha", "10.0.0.9")
	if err != nil {
		t.Fatalf("IssueClientCert failed: %v", err)
	}
	if bundle.PFXBase64 == "" {
		t.Fatalf("no PKCS#12 archive in the bundle; the Windows agent has nothing to present")
	}
	der, err := base64.StdEncoding.DecodeString(bundle.PFXBase64)
	if err != nil {
		t.Fatalf("pfx_base64 does not decode: %v", err)
	}
	// DecodeChain, not Decode: the archive carries the issuing CA alongside the
	// leaf and its key, which is what lets PFXImportCertStore build a chain on a
	// host that has not been given the CA any other way.
	key, cert, ca, err := pkcs12.DecodeChain(der, "")
	if err != nil {
		t.Fatalf("the archive does not open with an empty password, which is what the agent uses: %v", err)
	}
	if len(ca) == 0 {
		t.Errorf("the archive carries no issuing CA, so the imported certificate would not chain")
	}
	if key == nil {
		t.Errorf("the archive has no private key, so WinHTTP could not sign a handshake with it")
	}
	if cert.Subject.CommonName != "win11-alpha" {
		t.Errorf("the archive names %q; the hub binds requests to %q", cert.Subject.CommonName, "win11-alpha")
	}
}

// Whether the listener *asks* for a certificate is a separate decision from
// what it does with one, and it is not a free one: a TLS CertificateRequest has
// to be answered, and WinHTTP fails the handshake outright rather than
// answering it with an empty certificate. Turning "optional" on therefore took
// every Windows endpoint on the fleet offline at once - and off a hub they then
// could not reach to be given a certificate by. This pins the three modes to
// the handshake behaviour each one implies, because the difference between them
// is invisible until an agent that cannot answer meets one.
func TestClientCertModeDecidesWhetherTheHandshakeAsksAtAll(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	for _, tc := range []struct {
		mode     ClientCertMode
		want     tls.ClientAuthType
		wantPool bool
	}{
		{ClientCertsOff, tls.NoClientCert, false},
		{"", tls.VerifyClientCertIfGiven, true},
		{ClientCertsOptional, tls.VerifyClientCertIfGiven, true},
		{ClientCertsRequired, tls.VerifyClientCertIfGiven, true},
	} {
		srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0", ClientCerts: tc.mode})
		cfg, err := srv.tlsConfig()
		if err != nil {
			t.Fatalf("%q: tlsConfig failed: %v", tc.mode, err)
		}
		if cfg.ClientAuth != tc.want {
			t.Errorf("%q: ClientAuth is %v, want %v", tc.mode, cfg.ClientAuth, tc.want)
		}
		if (cfg.ClientCAs != nil) != tc.wantPool {
			t.Errorf("%q: ClientCAs pool present = %v, want %v", tc.mode, cfg.ClientCAs != nil, tc.wantPool)
		}
	}

	// Off is a recovery setting, not a spelling mistake: an unrecognized value
	// has to stop the hub rather than quietly pick one of the three.
	for _, bad := range []string{"yes", "true", "require", "optionall"} {
		if _, err := ParseClientCertMode(bad); err == nil {
			t.Errorf("ParseClientCertMode(%q) was accepted", bad)
		}
	}
	for in, want := range map[string]ClientCertMode{
		"":          ClientCertsOptional,
		"OFF":       ClientCertsOff,
		" required": ClientCertsRequired,
	} {
		got, err := ParseClientCertMode(in)
		if err != nil || got != want {
			t.Errorf("ParseClientCertMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// TestTheConsoleCanSeeWhichEndpointsAreCertificateBound covers the reading an
// operator has to take before turning --client-certs required on. Without it
// the only way to find out who would fall off the fleet is to turn it on and
// watch.
func TestTheConsoleCanSeeWhichEndpointsAreCertificateBound(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	defer srv.Close()

	srv.SetTLS(TLSOptions{Listen: "127.0.0.1:0"})
	base := mtlsListener(t, srv)

	// One endpoint reports under a certificate, one under the key alone.
	bound := agentClient(t, srv, issueAgentCert(t, srv.pki, "linux-alpha"))
	if code, err := postTelemetryAs(t, srv, bound, base, "linux-alpha", nil); err != nil || code != http.StatusOK {
		t.Fatalf("certificate holder got %d (err %v); want 200", code, err)
	}
	plain := agentClient(t, srv, nil)
	if code, err := postTelemetryAs(t, srv, plain, base, "linux-beta", nil); err != nil || code != http.StatusOK {
		t.Fatalf("key-only endpoint got %d (err %v); want 200", code, err)
	}

	byID := func() map[string]string {
		eps, err := store.ListEndpoints("")
		if err != nil {
			t.Fatalf("listing endpoints: %v", err)
		}
		out := map[string]string{}
		for _, e := range eps {
			out[e.ID] = e.CertCN
		}
		return out
	}

	seen := byID()
	if seen["linux-alpha"] != "linux-alpha" {
		t.Errorf("an endpoint that reported under its certificate shows cert_cn %q; want %q", seen["linux-alpha"], "linux-alpha")
	}
	if seen["linux-beta"] != "" {
		t.Errorf("an endpoint that never presented a certificate shows cert_cn %q; want empty", seen["linux-beta"])
	}

	// An endpoint that stops presenting one has to stop showing one, or the
	// console keeps reporting a binding that is no longer being enforced.
	if code, err := postTelemetryAs(t, srv, plain, base, "linux-alpha", nil); err != nil || code != http.StatusOK {
		t.Fatalf("the same endpoint reporting without a certificate got %d (err %v); want 200", code, err)
	}
	if cn := byID()["linux-alpha"]; cn != "" {
		t.Errorf("an endpoint that stopped presenting a certificate still shows cert_cn %q; want empty", cn)
	}
}

func TestResponseRoutesFailClosedByDefault(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	if srv.ResponseEnabled() {
		t.Fatalf("unreleased response routes must be disabled by default")
	}

	routes := []struct {
		method string
		path   string
		body   string
	}{
		// 10. Next-Gen Response & Forensic Collection API
		{http.MethodPost, "/api/v1/response/jobs", `{"action_kind":"forensic_collect"}`},
		{http.MethodGet, "/api/v1/response/jobs", ""},
		{http.MethodPost, "/api/v1/response/jobs/cancel", `{"job_id":"test-job-1"}`},
		{http.MethodPost, "/api/v1/response/jobs/ack", `{"job_id":"test-job-1","lease_id":"lease-1"}`},
		{http.MethodPost, "/api/v1/response/jobs/result", `{"job_id":"test-job-1","lease_id":"lease-1","state":"succeeded"}`},

		// 11. Encrypted Evidence Storage & Export API
		{http.MethodPost, "/api/v1/evidence/bundles", `{"endpoint_id":"ep-1","profile":"diagnostic"}`},
		{http.MethodGet, "/api/v1/evidence/bundles", ""},
		{http.MethodPost, "/api/v1/evidence/items?bundle_id=b-1&name=sys.txt", "data"},
		{http.MethodPost, "/api/v1/evidence/finalize", `{"bundle_id":"b-1"}`},
		{http.MethodPost, "/api/v1/evidence/bundles/hold", `{"bundle_id":"b-1","reason":"legal"}`},
		{http.MethodGet, "/api/v1/evidence/export?bundle_id=b-1", ""},

		// 12. Interactive Remote Pseudoterminal Shell API
		{http.MethodPost, "/api/v1/terminal/sessions", `{"endpoint_id":"ep-1","program":"/bin/bash"}`},
		{http.MethodGet, "/api/v1/terminal/sessions", ""},
		{http.MethodPost, "/api/v1/terminal/sessions/close", `{"session_id":"s-1"}`},
		{http.MethodPost, "/api/v1/terminal/frames", `{"session_id":"s-1","type":"stdin","data":"dGVzdA=="}`},
		{http.MethodGet, "/api/v1/terminal/ws/operator?session_id=s-1&token=t", ""},
		{http.MethodGet, "/api/v1/terminal/ws/agent?session_id=s-1&endpoint_id=ep-1&token=t", ""},

		// 13. Versioned Immutable Script Library & Execution API
		{http.MethodPost, "/api/v1/scripts", `{"name":"test.sh","interpreter":"/bin/sh","source":"echo 1\n"}`},
		{http.MethodGet, "/api/v1/scripts", ""},
		{http.MethodPost, "/api/v1/scripts/run", `{"script_id":"sc-1","endpoint_id":"ep-1"}`},

		// 14. Software Inventory & CVE Vulnerability Correlation API
		{http.MethodPost, "/api/v1/software", `{"endpoint_id":"ep-1","items":[{"name":"openssh","version":"9.0"}]}`},
		{http.MethodGet, "/api/v1/software?endpoint_id=ep-1", ""},
		{http.MethodGet, "/api/v1/vulnerabilities", ""},
		{http.MethodPost, "/api/v1/vulnerabilities/sync", `{}`},
	}

	handler := srv.Handler()

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			var bodyReader io.Reader
			if rt.body != "" {
				bodyReader = strings.NewReader(rt.body)
			}
			req := httptest.NewRequest(rt.method, rt.path, bodyReader)
			req.Header.Set("X-API-Key", "mock_admin_token")
			if rt.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusNotFound {
				t.Errorf("%s %s returned %d, want 404", rt.method, rt.path, w.Code)
			}
			if !strings.Contains(w.Body.String(), "response subsystem is disabled") {
				t.Errorf("%s %s body %q does not mention response subsystem disabled", rt.method, rt.path, w.Body.String())
			}
		})
	}

	// Verify database remains untouched (zero rows in all response/evidence/script/vuln tables)
	for _, tbl := range []string{
		"response_jobs", "evidence_bundles", "evidence_items",
		"scripts", "software_inventory", "vulnerabilities",
	} {
		var count int
		row := store.DB().QueryRow("SELECT COUNT(*) FROM " + tbl)
		if err := row.Scan(&count); err == nil {
			if count != 0 {
				t.Errorf("table %s has %d rows, expected 0", tbl, count)
			}
		}
	}

	// Verify telemetry response does not emit response_offers
	telemetryReq := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(`[{"endpoint_id":"ep-1","event_type":"heartbeat"}]`))
	telemetryReq.Header.Set(deviceCredentialHeader, issueTestCredential(t, store, "ep-1"))
	telemetryReq.Header.Set("Content-Type", "application/json")
	wTel := httptest.NewRecorder()
	handler.ServeHTTP(wTel, telemetryReq)
	if wTel.Code != http.StatusOK {
		t.Fatalf("telemetry was refused: %d %s", wTel.Code, wTel.Body.String())
	}
	if strings.Contains(wTel.Body.String(), "response_offers") {
		t.Errorf("telemetry response contained response_offers while gated off: %s", wTel.Body.String())
	}
}

func TestPackageNameRejectsPathVersions(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"../escape", "1.2.3/../../escape", `1.2.3\escape`, "", "1.2.3?x"} {
		if got := agentPackageName(version, "deb"); got != "" {
			t.Errorf("accepted unsafe version %q: %q", version, got)
		}
	}
}

func TestVulnerabilitySyncBoundaries(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	srv.SetResponseEnabled(true)
	if err := store.UpsertOperator("analyst@example.invalid", "analyst", "fixture"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/vulnerabilities", "/api/v1/vulnerabilities/sync"} {
		req := httptest.NewRequest("POST", path, strings.NewReader(`{"vulnerabilities":[{"cve_id":"CVE-2026-0001"}]}`))
		req.AddCookie(sessionFor(t, srv, "analyst@example.invalid", "analyst"))
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s non-admin mutation: %d", path, w.Code)
		}
	}
	req := httptest.NewRequest("POST", "/api/v1/vulnerabilities/sync", strings.NewReader(`{"online":true,"nvd_url":"http://127.0.0.1:1/fixture","cisa_kev_url":"disabled"}`))
	req.Header.Set("X-API-Key", "mock_admin_token")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid online source: %d", w.Code)
	}
}

func TestSetupStateRemainsJSONData(t *testing.T) {
	t.Parallel()
	sentinel := `</script><script>window.fixtureExecuted=true</script>"` + "\u2028"
	doc, _ := setupWizardDocument(sentinel, "1.8.38", false)
	start := strings.Index(string(doc), "var SETUP=") + len("var SETUP=")
	end := strings.Index(string(doc)[start:], ",current=0") + start
	var state map[string]interface{}
	if start < len("var SETUP=") || end < start {
		t.Fatal("setup state missing")
	}
	if err := json.Unmarshal(doc[start:end], &state); err != nil {
		t.Fatal(err)
	}
	if state["csrf"] != sentinel {
		t.Fatal("state changed")
	}
	if bytes.Contains(doc[start:end], []byte("</script>")) {
		t.Fatal("JSON escapes inline script")
	}
}

// Linux agents take updates over root access (scripts/update-linux-agents.sh):
// the hub neither queues nor offers them one, and says so when one is named.
func TestTheAuthorizedRouteRefusesNamedLinuxAgents(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	seedSignedRelease(t, srv.binaryDir, "ominull-agent-windows-1.1.0.msi")
	seedEndpointWithCapability(t, store, "linux-a", "Linux 6.8.0-40-generic", "1.0.0", "deb")
	seedEndpointWithCapability(t, store, "win-a", "Windows 11", "1.0.0", "msi")
	seedEndpointWithCapability(t, store, "win-b", "Windows 11", "1.0.0", "msi")

	post := func(body string) int {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/agents/update", strings.NewReader(body))
		r.Header.Set("X-API-Key", "mock_admin_token")
		return serveAuthorized(t, srv.Handler(), r).Code
	}
	for _, body := range []string{
		`{"endpoint_ids":["linux-a"],"version":"1.1.0"}`,
		`{"endpoint_ids":["win-a","linux-a"],"version":"1.1.0"}`,
		`{"all":true,"canary":["linux-a"],"version":"1.1.0"}`,
	} {
		if code := post(body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want refused", body, code)
		}
	}
	if code := post(`{"all":true,"canary":["win-a"],"version":"1.1.0"}`); code != http.StatusOK {
		t.Errorf("a Windows canary with a Linux machine in the fleet: got %d", code)
	}
}

func TestLinuxAgentsAreNotUpdatedThroughTheHub(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()

	seedSignedRelease(t, srv.binaryDir, "ominull-agent_1.1.0_amd64.deb")
	seedSignedRelease(t, srv.binaryDir, "ominull-agent-windows-1.1.0.msi")
	seedEndpointWithCapability(t, store, "linux-a", "Linux 6.8.0-40-generic", "1.0.0", "deb")
	seedEndpointWithCapability(t, store, "win-a", "Windows 11", "1.0.0", "msi")

	push := func(body map[string]interface{}) map[string][]map[string]string {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(raw))
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.authMiddleware(srv.handleAgentsUpdate)(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("update %v: %d %s", body, w.Code, w.Body.String())
		}
		var out map[string]json.RawMessage
		json.NewDecoder(w.Body).Decode(&out)
		res := map[string][]map[string]string{}
		for _, k := range []string{"scheduled", "unsupported"} {
			var list []map[string]string
			json.Unmarshal(out[k], &list)
			res[k] = list
		}
		return res
	}

	all := push(map[string]interface{}{"all": true, "version": "1.1.0"})
	if len(all["scheduled"]) != 1 || all["scheduled"][0]["endpoint_id"] != "win-a" {
		t.Errorf("all scheduled %v, want the Windows endpoint only", all["scheduled"])
	}
	if len(all["unsupported"]) != 0 {
		t.Errorf("all listed %v as unsupported, want Linux left out quietly", all["unsupported"])
	}

	named := push(map[string]interface{}{"endpoint_ids": []string{"linux-a"}, "version": "1.1.0"})
	if len(named["scheduled"]) != 0 || len(named["unsupported"]) != 1 ||
		!strings.Contains(named["unsupported"][0]["reason"], "update-linux-agents.sh") {
		t.Errorf("naming a Linux endpoint: %v", named)
	}
	if job, _ := store.GetAgentUpdateJob("linux-a"); job != nil {
		t.Errorf("a job was queued for a Linux endpoint: %+v", job)
	}

	// A job left from before is not offered.
	if err := store.RequestAgentUpdate("linux-a", "1.1.0"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/events", nil)
	resp, err := srv.telemetryControlResponse(req, "default", "linux-a", "1.0.0", "deb")
	if err != nil {
		t.Fatal(err)
	}
	if _, offered := resp["agent_update"]; offered {
		t.Errorf("a Linux agent was offered an update: %v", resp["agent_update"])
	}
}
