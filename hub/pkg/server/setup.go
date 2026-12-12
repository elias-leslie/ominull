package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"ominull/hub/pkg/configuration"
	"ominull/hub/pkg/diagnostics"
	"ominull/hub/pkg/setup"
)

const setupSessionCookie = "ominull_setup"
const setupSessionTTL = 30 * time.Minute

type setupSession struct {
	CSRF      string
	ExpiresAt time.Time
}

type setupApplyRequest struct {
	Configuration    configuration.Config `json:"configuration"`
	LocalAdminEmail  string               `json:"local_admin_email"`
	OIDCClientSecret string               `json:"oidc_client_secret,omitempty"`
}

func (s *Server) SetSetupPaths(tokenPath, configPath, dbPath, adminPath, binaryDir string) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if strings.TrimSpace(tokenPath) != "" {
		s.setupTokenPath = tokenPath
	}
	s.setupConfigPath = configPath
	s.setupDBPath = dbPath
	if strings.TrimSpace(adminPath) == "" {
		adminPath = "/etc/ominull/admin.key"
	}
	s.setupAdminPath = adminPath
	s.setupBinaryDir = binaryDir
}

func (s *Server) setupIsComplete() bool {
	value, err := s.store.GetSetting("setup.complete")
	return err == nil && strings.EqualFold(strings.TrimSpace(value), "true")
}

func (s *Server) setupSessionFromRequest(r *http.Request) (setupSession, bool) {
	cookie, err := r.Cookie(setupSessionCookie)
	if err != nil || cookie.Value == "" {
		return setupSession{}, false
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	session, ok := s.setupSessions[cookie.Value]
	if !ok || time.Now().UTC().After(session.ExpiresAt) {
		delete(s.setupSessions, cookie.Value)
		return setupSession{}, false
	}
	return session, true
}

func setupRandomString(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (s *Server) createSetupSession(w http.ResponseWriter, r *http.Request) error {
	id, err := setupRandomString(32)
	if err != nil {
		return err
	}
	csrf, err := setupRandomString(24)
	if err != nil {
		return err
	}
	s.setupMu.Lock()
	s.setupSessions[id] = setupSession{CSRF: csrf, ExpiresAt: time.Now().UTC().Add(setupSessionTTL)}
	s.setupMu.Unlock()
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name: setupSessionCookie, Value: id, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: int(setupSessionTTL / time.Second),
	})
	return nil
}

func (s *Server) invalidateSetupSessions(w http.ResponseWriter, r *http.Request) {
	s.setupMu.Lock()
	s.setupSessions = map[string]setupSession{}
	s.setupMu.Unlock()
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name: setupSessionCookie, Value: "", Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

func (s *Server) setupCSRF(r *http.Request) (setupSession, bool) {
	session, ok := s.setupSessionFromRequest(r)
	if !ok {
		return setupSession{}, false
	}
	presented := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if presented == "" && r.Method == http.MethodPost {
		presented = strings.TrimSpace(r.PostFormValue("csrf_token"))
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !secureStringEqual(presented, session.CSRF) {
		return setupSession{}, false
	}
	return session, true
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/setup" && r.URL.Path != "/setup/" {
		http.NotFound(w, r)
		return
	}
	gateNonce := newCSPNonce()
	setConsoleSecurityHeaders(w, gateNonce)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if session, ok := s.setupSessionFromRequest(r); ok {
		doc, nonce := setupWizardDocument(session.CSRF, s.agentVersion, s.setupIsComplete())
		setConsoleSecurityHeaders(w, nonce)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(doc)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(setupGateDocument(gateNonce, s.agentVersion, ""))
}

// handleSetupSession exchanges the local setup token for a session. The token comes
// only in the request body, never the URL.
func (s *Server) handleSetupSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var token string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "unreadable setup token body")
			return
		}
		token = body.Token
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSONError(w, http.StatusBadRequest, "unreadable setup token body")
			return
		}
		token = r.PostFormValue("token")
	}
	s.setupMu.Lock()
	tokenPath := s.setupTokenPath
	s.setupMu.Unlock()
	ok, err := setup.Consume(tokenPath, token)
	if err != nil || !ok {
		status, message := http.StatusUnauthorized, "Invalid or used token. Run sudo ominullctl setup-token --rotate on the hub."
		if err != nil {
			status, message = http.StatusInternalServerError, "Check that the hub service can read and clear the setup token file."
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			nonce := newCSPNonce()
			setConsoleSecurityHeaders(w, nonce)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(setupGateDocument(nonce, s.agentVersion, message))
		} else {
			writeJSONError(w, status, message)
		}
		return
	}
	if err := s.createSetupSession(w, r); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "setup session could not be created")
		return
	}
	if s.setupIsComplete() {
		s.auditAs(r, "local-recovery", "SETUP_REOPENED", "setup", "Opened a recovery setup session with a fresh local token")
	} else {
		s.auditAs(r, "local-setup", "SETUP_STARTED", "setup", "Started first-run setup with the local one-time token")
	}
	if strings.Contains(r.Header.Get("Accept"), "text/html") || !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "authenticated", "redirect": "/setup"})
}

func (s *Server) setupOrAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.setupCSRF(r); ok {
			r.Header.Set("X-Role", "admin")
			r.Header.Set("X-Username", "local-setup")
			next(w, r)
			return
		}
		if _, ok := s.setupSessionFromRequest(r); ok && r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}
		if r.Method == http.MethodPost {
			// Saving setup can grant administrator access. A normal tenant
			// credential must never stand in for a local recovery session.
			s.authMiddleware(requireAdmin(next))(w, r)
			return
		}
		s.authMiddleware(next)(w, r)
	}
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	results := s.runDiagnostics(r.Context())
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"setup_complete": s.setupIsComplete(),
		"configuration":  s.setupConfiguration(),
		"results":        results,
		"has_failures":   diagnostics.HasFailure(results),
	})
}

func (s *Server) setupConfiguration() configuration.Config {
	raw, err := s.store.GetSetting("setup.configuration")
	if err != nil || strings.TrimSpace(raw) == "" {
		return configuration.Config{}
	}
	var cfg configuration.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return configuration.Config{}
	}
	return cfg
}

func (s *Server) handleSetupApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req setupApplyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "unreadable setup body")
		return
	}
	req.Configuration = req.Configuration.Normalized()
	req.Configuration.ApplyOnStartup = os.Getenv("OMINULL_SETUP_DIR") != ""
	req.Configuration.SetupComplete = s.setupIsComplete()
	if req.Configuration.OIDCIssuer == "" && strings.TrimSpace(req.OIDCClientSecret) != "" {
		writeJSONError(w, http.StatusBadRequest, "Enter the OpenID Connect issuer or clear the client secret.")
		return
	}
	if err := validateSetup(&req.Configuration); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	previousConfiguration := s.setupConfiguration()
	email := strings.ToLower(strings.TrimSpace(req.LocalAdminEmail))
	if email == "" || !strings.Contains(email, "@") {
		writeJSONError(w, http.StatusBadRequest, "Enter the administrator email in Network.")
		return
	}
	s.setupMu.Lock()
	configPath, dbPath, adminPath, binaryDir := s.setupConfigPath, s.setupDBPath, s.setupAdminPath, s.setupBinaryDir
	s.setupMu.Unlock()
	restartRequired := configPath != "" && (!s.setupRuntimeMatches(req.Configuration) ||
		!strings.EqualFold(previousConfiguration.TLSMode, req.Configuration.TLSMode))
	if configPath != "" {
		if !req.Configuration.ApplyOnStartup {
			contents := req.Configuration.Environment(dbPath, adminPath, binaryDir, s.setupTokenPath)
			if err := configuration.WriteEnvironmentAtomic(configPath, contents); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "Could not write the hub configuration. Check the service account’s access to the configuration directory.")
				return
			}
		}
		secretPath := oidcSecretPath(configPath, req.Configuration.ApplyOnStartup)
		oldPath := oidcSecretPath(configPath, previousConfiguration.ApplyOnStartup)
		sameClient := req.Configuration.OIDCIssuer != "" && previousConfiguration.OIDCIssuer == req.Configuration.OIDCIssuer && previousConfiguration.OIDCClientID == req.Configuration.OIDCClientID
		secret := strings.TrimSpace(req.OIDCClientSecret)
		if secret == "" && sameClient && oldPath != secretPath {
			var err error
			if secret, err = readOIDCSecret(oldPath); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		if secret != "" {
			if err := configuration.WriteEnvironmentAtomic(secretPath, secret+"\n"); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "OIDC secret could not be stored")
				return
			}
		} else if !sameClient || oldPath != secretPath {
			if err := removeOIDCSecret(secretPath); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "OIDC secret could not be removed safely")
				return
			}
		}
	}
	if err := s.store.UpsertOperator(email, "admin", "local-setup"); err != nil {
		writeJSONError(w, http.StatusBadRequest, "local administrator could not be saved: "+err.Error())
		return
	}
	adapter := ""
	if req.Configuration.Cloudflare {
		adapter = "tunnel-access-guided"
	}
	for key, value := range map[string]string{
		"setup.network_mode":     req.Configuration.NetworkMode,
		"setup.console_hostname": req.Configuration.ConsoleHostname,
		"oidc.issuer":            req.Configuration.OIDCIssuer,
		"oidc.client_id":         req.Configuration.OIDCClientID,
		"oidc.redirect_url":      req.Configuration.OIDCRedirectURL,
		"cloudflare.adapter":     adapter,
	} {
		if err := s.store.SetSetting(key, value); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not save "+key+". Check the hub database and disk space.")
			return
		}
	}
	// This is the package startup record. Publish it only after the files,
	// operator and supporting settings have all been saved successfully.
	encoded, err := json.Marshal(req.Configuration)
	if err != nil || s.store.SetSetting("setup.configuration", string(encoded)) != nil {
		writeJSONError(w, http.StatusInternalServerError, "Could not save startup settings. Check the hub database and disk space.")
		return
	}
	s.audit(r, "SETUP_APPLIED", "setup", "Saved first-run network, TLS, identity, and optional Cloudflare adapter configuration")
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "saved", "restart_required": restartRequired})
}

func validateSetup(cfg *configuration.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.ConsoleURL == "" || cfg.AgentURL == "" {
		return errors.New("Enter the console URL and the HTTPS agent URL in Network.")
	}
	console, _ := url.Parse(cfg.ConsoleURL)
	agent, _ := url.Parse(cfg.AgentURL)
	if cfg.ConsoleHostname != "" && !strings.EqualFold(cfg.ConsoleHostname, console.Hostname()) {
		return errors.New("Use the console URL’s hostname for the console hostname.")
	}
	cfg.AccessTeam = strings.TrimSpace(cfg.AccessTeam)
	cfg.AccessAudience = strings.TrimSpace(cfg.AccessAudience)
	if (cfg.AccessTeam == "") != (cfg.AccessAudience == "") || (cfg.Cloudflare && cfg.AccessTeam == "") {
		return errors.New("Enter both the Cloudflare Access team and application audience.")
	}
	for _, value := range append([]string{cfg.AccessTeam, cfg.AccessAudience, cfg.ConsoleTLSListen, cfg.ConsoleTLSCertFile, cfg.ConsoleTLSKeyFile, cfg.TLSCertFile, cfg.TLSKeyFile}, cfg.TLSHosts...) {
		if strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("Use a single line for each certificate, listener and Access setting.")
		}
	}
	for _, pair := range [][2]string{{cfg.TLSCertFile, cfg.TLSKeyFile}, {cfg.ConsoleTLSCertFile, cfg.ConsoleTLSKeyFile}} {
		if pair[0] != "" || pair[1] != "" {
			if _, err := tls.LoadX509KeyPair(pair[0], pair[1]); err != nil {
				return errors.New("Check that the certificate and key match and the hub service can read both files.")
			}
		}
	}
	// hubSANs already includes the console name. The agent may have its
	// own DNS name, which must also be on the certificate actually served.
	if cfg.TLSMode == "self-issued" && !strings.EqualFold(agent.Hostname(), console.Hostname()) && !slices.Contains(cfg.TLSHosts, agent.Hostname()) {
		cfg.TLSHosts = append(cfg.TLSHosts, agent.Hostname())
	}
	return nil
}

func (s *Server) setupRuntimeMatches(cfg configuration.Config) bool {
	if strings.TrimRight(strings.TrimSpace(s.hubURL), "/") != cfg.ConsoleURL ||
		strings.TrimRight(strings.TrimSpace(s.agentHubURL), "/") != cfg.AgentURL ||
		strings.TrimSpace(s.tlsOpts.CertFile) != cfg.TLSCertFile ||
		strings.TrimSpace(s.tlsOpts.KeyFile) != cfg.TLSKeyFile ||
		!strings.EqualFold(strings.TrimSpace(string(s.tlsOpts.ClientCerts)), cfg.ClientCerts) ||
		(cfg.ConsoleHostname != "" && s.consoleTLSOpts.Hostname != "" && !strings.EqualFold(s.consoleTLSOpts.Hostname, cfg.ConsoleHostname)) ||
		(cfg.ConsoleTLSListen != "" && s.consoleTLSOpts.Listen != cfg.ConsoleTLSListen) ||
		(cfg.ConsoleTLSCertFile != "" && s.consoleTLSOpts.CertFile != cfg.ConsoleTLSCertFile) ||
		(cfg.ConsoleTLSKeyFile != "" && s.consoleTLSOpts.KeyFile != cfg.ConsoleTLSKeyFile) {
		return false
	}
	activeHosts := append([]string(nil), s.tlsOpts.Hosts...)
	configuredHosts := append([]string(nil), cfg.TLSHosts...)
	sort.Strings(activeHosts)
	sort.Strings(configuredHosts)
	if !slices.Equal(activeHosts, configuredHosts) {
		return false
	}
	if cfg.AccessTeam == "" && cfg.AccessAudience == "" {
		return s.access == nil
	}
	return s.access != nil && s.access.team == cfg.AccessTeam && s.access.aud == cfg.AccessAudience
}

func removeOIDCSecret(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("OIDC secret path is not a regular file")
	}
	return os.Remove(path)
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	results := s.runDiagnostics(r.Context())
	if diagnostics.HasFailure(results) {
		writeJSON(w, http.StatusConflict, map[string]interface{}{"error": "resolve failed diagnostics before completing setup", "results": results})
		return
	}
	if err := s.store.SetSetting("setup.complete", "true"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "setup state could not be saved")
		return
	}
	cfg := s.setupConfiguration()
	cfg.SetupComplete = true
	if encoded, err := json.Marshal(cfg); err == nil {
		_ = s.store.SetSetting("setup.configuration", string(encoded))
	}
	s.audit(r, "SETUP_COMPLETED", "setup", "Completed first-run setup after diagnostics passed")
	s.invalidateSetupSessions(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "complete"})
}

func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/status" {
		http.NotFound(w, r)
		return
	}
	_, session := s.consoleSession(r)
	_, setupSession := s.setupSessionFromRequest(r)
	authorized := session || setupSession || secureStringEqual(strings.TrimSpace(r.Header.Get("X-API-Key")), s.adminKey)
	if !authorized {
		if _, ok := s.access.Verify(r); ok {
			authorized = true
		}
	}
	if !authorized {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	nonce := newCSPNonce()
	setConsoleSecurityHeaders(w, nonce)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := `<!doctype html>
<html lang="en">
<head>` + consoleSharedHead("Ominull status", nonce, s.agentVersion) + `</head>
<body class="setup-page">
<main class="setup-shell">
  <header class="setup-head"><div><h1>Ominull status</h1><p class="sub">Live checks for host, packages, network, certificates, agent transport, identity, and fleet proof.</p></div><a class="btn" href="/">Open console</a></header>
  <section class="setup-step"><div class="setup-actions"><div><h2>System checks</h2></div><div><button id="rerun" class="btn btn-primary" type="button">Run checks again</button></div></div><div id="checks"><p class="empty">Running diagnostics…</p></div></section>
</main>
<script nonce="` + nonce + `">
(function(){
  "use strict";
  var checks=document.querySelector("#checks"), rerun=document.querySelector("#rerun");
` + diagnosticsRendererJS + `
  function load(){rerun.disabled=true;rerun.textContent="Running…";return fetch("/api/v1/setup/status",{credentials:"same-origin"}).then(function(response){if(!response.ok)throw new Error("diagnostics request failed");return response.json();}).then(function(body){renderChecks(checks,body);}).catch(function(error){checks.textContent=error.message;}).finally(function(){rerun.disabled=false;rerun.textContent="Run checks again";});}
  rerun.addEventListener("click",load);load();
})();
</script>
</body></html>`
	_, _ = w.Write([]byte(page))
}

func (s *Server) runDiagnostics(ctx context.Context) []diagnostics.Result {
	checks := append(s.diagnosticChecks(), s.checkSetupTelemetry, s.checkResponseTrust)
	results := diagnostics.Runner{Timeout: 8 * time.Second, Limit: 4, Checks: checks}.Run(ctx)
	cfg := s.setupConfiguration()
	for i := range results {
		r := &results[i]
		switch r.ID {
		case "network":
			if cfg.ConsoleURL == "" || cfg.AgentURL == "" {
				r.State = diagnostics.Fail
				r.Summary = "The console and agent URLs are not both saved."
				r.Evidence = ""
				r.Remediation = "Enter both URLs in Network and save them in Security."
			} else if r.State == diagnostics.Pass && s.setupConfigPath != "" && !s.setupRuntimeMatches(cfg) {
				r.State = diagnostics.Fail
				r.Summary = "The running hub is not using the saved settings."
				r.Evidence = "Saved console " + safeURL(cfg.ConsoleURL) + " · agent " + safeURL(cfg.AgentURL)
				r.Remediation = "Restart ominull-hub.service and reopen setup with a fresh token. If this persists, check for command-line overrides."
			}
		case "package":
			if r.State == diagnostics.Fail && r.Evidence != "" {
				r.Remediation = "Restore the listed agent files from the matching signed release in " + s.binaryDir + ". If the hub or ominullctl is missing, repair the hub package."
			}
		case "heartbeats":
			r.Title = "Native agent heartbeat"
		case "native_transport":
			r.Title = "Local transport test"
		}
	}
	return results
}

func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return "configured"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func secureStringEqual(a, b string) bool {
	if len(a) != len(b) || a == "" {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

var setupGateTemplate = template.Must(template.New("setup-gate").Parse(`<!doctype html>
<html lang="en"><head>{{.Head}}<link rel="stylesheet" href="/pages.css"></head>
<body class="setup-page"><main class="gate">
<form method="post" action="/api/v1/setup/session">
  <h1>Ominull setup</h1>
  <p>On the hub, run <code>sudo ominullctl setup-token</code>. To resume after a restart or recover access, run <code>sudo ominullctl setup-token --rotate</code>.</p>
  {{if .Message}}<p class="setup-message" data-tone="crit" role="alert">{{.Message}}</p>{{end}}
  <label for="token">One-use setup token</label>
  <input type="password" id="token" name="token" autocomplete="off" required autofocus>
  <button class="btn btn-primary" type="submit">Open setup</button>
</form></main></body></html>`))

func setupGateDocument(nonce, version, message string) []byte {
	var b strings.Builder
	_ = setupGateTemplate.Execute(&b, map[string]any{
		"Head":    template.HTML(consoleSharedHead("Ominull setup", nonce, version)),
		"Message": message,
	})
	return []byte(b.String())
}
