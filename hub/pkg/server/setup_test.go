package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"ominull/hub/pkg/diagnostics"
	"ominull/hub/pkg/setup"
	"ominull/hub/pkg/storage"
)

func setupCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	resp := &http.Response{Header: w.Header()}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != setupSessionCookie {
		t.Fatalf("setup session returned %d cookies, expected one setup cookie", len(cookies))
	}
	return cookies[0]
}

func setupCSRFToken(t *testing.T, body string) string {
	t.Helper()
	match := regexp.MustCompile(`"csrf":"([^"]+)"`).FindStringSubmatch(body)
	if len(match) != 2 || match[1] == "" {
		t.Fatalf("setup document did not contain a CSRF token")
	}
	return match[1]
}

func setupCall(t *testing.T, srv *Server, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

func TestFirstRunSetupConsumesLocalTokenAndUsesCSRFSession(t *testing.T) {
	t.Setenv("OMINULL_SETUP_DIR", "")
	srv, store := setupTestServer(t)
	defer store.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "setup.token")
	envPath := filepath.Join(root, "hub.env")
	if err := setup.Ensure(tokenPath); err != nil {
		t.Fatalf("setup.Ensure: %v", err)
	}
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("read setup token: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	srv.SetSetupPaths(tokenPath, envPath, filepath.Join(root, "ominull.db"), filepath.Join(root, "admin.key"), root)

	gate := setupCall(t, srv, http.MethodGet, "/setup", "", nil, "")
	if gate.Code != http.StatusOK || !strings.Contains(gate.Body.String(), "ominullctl setup-token") {
		t.Fatalf("setup gate did not render (HTTP %d)", gate.Code)
	}

	opened := setupCall(t, srv, http.MethodPost, "/api/v1/setup/session", `{"token":"`+token+`"}`, nil, "")
	if opened.Code != http.StatusOK {
		t.Fatalf("valid setup token refused: %d %s", opened.Code, opened.Body.String())
	}
	cookie := setupCookie(t, opened)

	replay := setupCall(t, srv, http.MethodPost, "/api/v1/setup/session", `{"token":"`+token+`"}`, nil, "")
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("setup token was reusable: %d %s", replay.Code, replay.Body.String())
	}

	form := httptest.NewRequest(http.MethodPost, "/api/v1/setup/session", strings.NewReader("token=invalid-fixture"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.Header.Set("Accept", "text/html")
	retry := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retry, form)
	if retry.Code != http.StatusUnauthorized || !strings.Contains(retry.Body.String(), "setup-token --rotate") || strings.Contains(retry.Body.String(), "invalid-fixture") {
		t.Error("the browser could not retry without exposing the rejected token")
	}

	wizard := setupCall(t, srv, http.MethodGet, "/setup", "", cookie, "")
	if wizard.Code != http.StatusOK || !strings.Contains(wizard.Body.String(), "Ominull setup wizard") {
		t.Fatalf("setup session did not open wizard (HTTP %d)", wizard.Code)
	}
	csrf := setupCSRFToken(t, wizard.Body.String())
	for _, want := range []string{"data-step=\"0\"", "data-step=\"4\"", "checks-preflight", "setup-generate", "ominullctl enrol push --platform"} {
		if !strings.Contains(wizard.Body.String(), want) {
			t.Errorf("setup wizard lacks %q", want)
		}
	}

	missingCSRF := setupCall(t, srv, http.MethodPost, "/api/v1/setup/apply", `{}`, cookie, "")
	if missingCSRF.Code != http.StatusForbidden {
		t.Fatalf("setup mutation without CSRF returned %d: %s", missingCSRF.Code, missingCSRF.Body.String())
	}

	installer := setupCall(t, srv, http.MethodPost, "/api/v1/enrolment/script", `{"platform":"windows","kind":"invitation"}`, cookie, csrf)
	if installer.Code != http.StatusOK || !strings.Contains(installer.Body.String(), "ominull-install.ps1") {
		t.Fatalf("setup session could not prepare the first Windows agent (HTTP %d)", installer.Code)
	}

	apply := setupCall(t, srv, http.MethodPost, "/api/v1/setup/apply", `{"configuration":{"network_mode":"lan","apply_on_startup":true,"tls_mode":"self-issued","console_url":"http://127.0.0.1:9999","agent_url":"https://127.0.0.1:9443"},"local_admin_email":"operator@example.invalid"}`, cookie, csrf)
	if apply.Code != http.StatusOK {
		t.Fatalf("setup apply failed: %d %s", apply.Code, apply.Body.String())
	}
	if srv.setupConfiguration().ApplyOnStartup {
		t.Fatal("client enabled packaged startup on a legacy install")
	}
	env, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read package environment: %v", err)
	}
	if strings.Contains(string(env), "device_credential") || strings.Contains(string(env), "client_secret") || strings.Contains(string(env), "service-token") {
		t.Fatal("package environment contains secret material")
	}

	status := setupCall(t, srv, http.MethodGet, "/api/v1/setup/status", "", cookie, "")
	if status.Code != http.StatusOK {
		t.Fatalf("setup status failed with session cookie: %d %s", status.Code, status.Body.String())
	}
	var statusBody struct {
		SetupComplete bool                 `json:"setup_complete"`
		HasFailures   bool                 `json:"has_failures"`
		Results       []diagnostics.Result `json:"results"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("decode setup status: %v", err)
	}
	for _, id := range []string{"package", "network", "telemetry"} {
		var result diagnostics.Result
		for _, check := range statusBody.Results {
			if check.ID == id {
				result = check
			}
		}
		if result.State != diagnostics.Fail || result.Remediation == "" {
			t.Errorf("missing actionable %s failure", id)
		}
		if id == "package" && (!strings.Contains(result.Evidence, "ominull-agent-windows-") || !strings.Contains(result.Remediation, srv.binaryDir)) {
			t.Error("package failure lacks the missing artifact or destination directory")
		}
	}
	if statusBody.SetupComplete || !statusBody.HasFailures {
		t.Fatalf("setup status did not retain incomplete proof state: %#v", statusBody)
	}
}

func TestSetupTokenIsNotAcceptedFromURL(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	path := filepath.Join(t.TempDir(), "setup.token")
	if err := setup.Ensure(path); err != nil {
		t.Fatal(err)
	}
	srv.SetSetupPaths(path, "", "", "", "")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/setup/session?token="+strings.TrimSpace(string(raw)), strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("setup token in URL was accepted: %d %s", w.Code, w.Body.String())
	}
}

func applySetupFixture(t *testing.T, srv *Server, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	srv.handleSetupApply(w, httptest.NewRequest(http.MethodPost, "/api/v1/setup/apply", strings.NewReader(body)))
	if w.Code != want {
		t.Fatalf("setup apply returned %d, want %d", w.Code, want)
	}
	return w
}

func TestSetupPackagedRestart(t *testing.T) {
	root := t.TempDir()
	t.Setenv("OMINULL_SETUP_DIR", root)
	srv, store := setupTestServer(t)
	defer store.Close()
	path := filepath.Join(root, "setup.env")
	srv.SetSetupPaths(filepath.Join(root, "setup.token"), path, "", "", srv.binaryDir)
	srv.SetConsoleTLS(ConsoleTLSOptions{Listen: ":8443", Hostname: "hub.lan"})
	const lan = `{"configuration":{"network_mode":"lan","console_url":"https://hub.lan:8443","agent_url":"https://device.lan:9443"},"local_admin_email":"admin@example.invalid"}`
	w := applySetupFixture(t, srv, lan, http.StatusOK)
	cfg := srv.setupConfiguration()
	if !cfg.ApplyOnStartup || !strings.Contains(w.Body.String(), `"restart_required":true`) {
		t.Error("packaged save did not schedule configuration for restart")
	}
	if len(cfg.TLSHosts) != 1 || cfg.TLSHosts[0] != "device.lan" {
		t.Error("the self-issued certificate would not cover the separate agent name")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("packaged save wrote an environment file")
	}
	if mode, err := store.GetSetting("setup.network_mode"); err != nil || mode != "lan" {
		t.Error("network mode was not saved")
	}
	if err := os.Mkdir(filepath.Join(root, "oidc-client.secret"), 0700); err != nil {
		t.Fatal(err)
	}
	const hosted = `{"configuration":{"network_mode":"cloudflare","cloudflare":true,"console_url":"https://console.example.invalid","agent_url":"https://agent.example.invalid","access_team":"team","access_audience":"app"},"local_admin_email":"new@example.invalid"}`
	applySetupFixture(t, srv, hosted, http.StatusInternalServerError)
	if after := srv.setupConfiguration(); after.AgentURL != cfg.AgentURL || !after.ApplyOnStartup {
		t.Error("failed save replaced the configuration used at restart")
	}
	if _, exists := store.GetOperatorRole("new@example.invalid"); exists {
		t.Error("failed file check granted administrator access")
	}
	if err := os.Remove(filepath.Join(root, "oidc-client.secret")); err != nil {
		t.Fatal(err)
	}
	applySetupFixture(t, srv, hosted, http.StatusOK)
	cfg = srv.setupConfiguration()
	if !cfg.ApplyOnStartup || !cfg.Cloudflare || cfg.AccessTeam != "team" || !srv.agentUsesSystemCA() {
		t.Error("retry did not save hosted settings and system trust")
	}
}

func TestSetupInvalidConfiguration(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	for _, fields := range []string{
		`"agent_url":"https://agent.lan"`,
		`"console_url":"https://hub.lan"`,
		`"console_url":"https://hub.lan","console_hostname":"elsewhere.lan","agent_url":"https://agent.lan"`,
		`"console_url":"https://hub.lan","agent_url":"https://agent.lan","access_team":"team"`,
		`"console_url":"https://hub.lan","agent_url":"https://agent.lan","cloudflare":true,"network_mode":"cloudflare"`,
		`"console_url":"https://hub.lan","agent_url":"https://agent.lan","tls_hosts":["bad\nname"]`,
	} {
		applySetupFixture(t, srv, `{"configuration":{`+fields+`},"local_admin_email":"new@example.invalid"}`, http.StatusBadRequest)
	}
	if _, exists := store.GetOperatorRole("new@example.invalid"); exists {
		t.Error("invalid setup granted administrator access")
	}
}

func TestSetupMutationsRequireSetupOrAdmin(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	for _, path := range []string{"/api/v1/setup/apply", "/api/v1/setup/complete"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		r.Header.Set("X-API-Key", "mock_tenant_token")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s returned %d for a tenant", path, w.Code)
		}
	}
}

func TestSetupNativeTelemetryProof(t *testing.T) {
	for _, platform := range []string{"linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			srv, store := setupTestServer(t)
			defer store.Close()
			srv.hubURL = "https://console.example.invalid"
			srv.SetAgentHubURL("https://agent.example.invalid")
			installer := renderInstaller(t, srv, platform, false)
			script := installer["script"].(string)
			if !strings.Contains(script, srv.agentHubURL) || strings.Contains(script, srv.hubURL) {
				t.Fatal("installer did not use the separate agent origin")
			}
			bundle := redeemForTest(t, srv, installer["enrollment_code"].(string), platform, "first")
			if bundle["agent_hub_url"] != srv.agentHubURL {
				t.Fatal("redemption returned the wrong agent URL")
			}
			ep := bundle["endpoint_id"].(string)
			capability := map[string]string{"linux": "deb", "windows": "msi"}[platform]
			pkg, _ := nativePackageForCapability(capability)
			batch := TelemetryBatchMessage{Type: "telemetry", EndpointID: ep, Hostname: "first", OS: platform,
				UpdateCapability: capability, InstallType: pkg.InstallType, PackageIdentifier: pkg.Identifier,
				DriverVersion: srv.agentVersion, RegisteredPackageVersion: srv.agentVersion, ProvenanceStatus: "native"}
			send := func(events ...storage.Event) {
				t.Helper()
				batch.Events = events
				payload, err := json.Marshal(batch)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(payload)))
				req.Header.Set(deviceCredentialHeader, bundle["device_credential"].(string))
				w := httptest.NewRecorder()
				srv.Handler().ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					t.Fatalf("telemetry HTTP %d", w.Code)
				}
			}
			check := func(want diagnostics.State) {
				t.Helper()
				got := srv.checkSetupTelemetry(t.Context())
				if got.State != want || (want == diagnostics.Pass && !strings.Contains(got.Evidence, ep)) {
					t.Fatalf("telemetry = %+v, want %s", got, want)
				}
			}
			check(diagnostics.Fail) // redemption alone
			send()
			if got := srv.checkHeartbeats(t.Context()); got.State != diagnostics.Pass {
				t.Fatal(got)
			}
			check(diagnostics.Fail) // a valid but empty heartbeat
			event := storage.Event{Timestamp: time.Now().Add(-2 * feedOnlineWindow), Protocol: 6, SrcIP: "10.0.0.2", DstIP: "10.0.0.3", DstPort: 443, ProcessPath: "browser"}
			send(event)
			check(diagnostics.Fail) // delayed, stale traffic
			event.Timestamp = time.Now().UTC()
			send(event)
			check(diagnostics.Pass)
			if evidence := srv.checkSetupTelemetry(t.Context()).Evidence; !strings.Contains(evidence, "Device credential only") {
				t.Error("credential-only heartbeat was not identified")
			}
			// A newer inventory timestamp cannot borrow the previous heartbeat proof.
			endpoint, err := store.GetEndpoint(ep)
			if err != nil || endpoint == nil {
				t.Fatal("missing enrolled endpoint")
			}
			endpoint.LastSeenAt = time.Now().UTC()
			if err := store.UpsertEndpoint(*endpoint); err != nil {
				t.Fatal(err)
			}
			check(diagnostics.Fail)
			send()
			check(diagnostics.Pass)
			if err := store.RevokeDeviceCredentials(ep); err != nil {
				t.Fatal(err)
			}
			check(diagnostics.Fail)
		})
	}
}

func TestPackagedOIDCSecretFollowsClient(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	path := filepath.Join(t.TempDir(), "hub.env")
	srv.SetSetupPaths("", path, "", "", srv.binaryDir)
	const setup = `{"configuration":{"network_mode":"lan","console_url":"https://hub.lan:8443","agent_url":"https://device.lan:9443","oidc_issuer":"https://login.example.invalid","oidc_client_id":"first","oidc_redirect_url":"https://hub.lan:8443/oidc/callback"},"local_admin_email":"admin@example.invalid"}`
	t.Setenv("OMINULL_SETUP_DIR", "")
	applySetupFixture(t, srv, setup, http.StatusOK)
	if err := os.WriteFile(oidcSecretPath(path, false), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OMINULL_SETUP_DIR", t.TempDir())
	applySetupFixture(t, srv, setup, http.StatusOK)
	if got, err := readOIDCSecret(oidcSecretPath(path, true)); err != nil || got != "fixture" {
		t.Fatal("upgrade lost the configured client's secret")
	}
	applySetupFixture(t, srv, strings.Replace(setup, "first", "other", 1), http.StatusOK)
	if got, err := readOIDCSecret(oidcSecretPath(path, true)); err != nil || got != "" {
		t.Fatal("new client inherited the old client's secret")
	}
}
