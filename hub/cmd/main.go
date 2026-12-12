package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ominull/hub/pkg/configuration"
	"ominull/hub/pkg/grants"
	"ominull/hub/pkg/server"
	"ominull/hub/pkg/setup"
	"ominull/hub/pkg/storage"
	"ominull/hub/pkg/terminal"
)

const banner = `
   ____  __  __ ___ _   _ _   _ _     _     
  / __ \|  \/  |_ _| \ | | | | | |   | |    
 | |  | | |\/| || ||  \| | | | | |   | |    
 | |  | | |  | || || |\  | |_| | |___| |___ 
  \____/|_|  |_|___|_| \_|\___/|_____|_____|
  Ominull Fleet Management Hub
`

// defaultAgentVersion is the agent release bundled with this hub build. It must track
// VERSION in scripts/build-packages.sh so endpoints are only offered packages that the
// hub can actually serve from its download directory.
const (
	defaultAgentVersion = "1.8.123"
)

// version is the git commit the binary was built from, set by
// scripts/deploy-hub.sh (-ldflags "-X main.version=<commit>").
var version string

func main() {
	configPath := findConfigArg(os.Args[1:])
	if configPath != "" {
		if err := loadConfigEnv(configPath); err != nil {
			log.Fatalf("[-] --config %s: %v", configPath, err)
		}
	}
	listenAddr := flag.String("listen", envOr("OMINULL_LISTEN", ":9999"), "HTTP listen address")
	dbPath := flag.String("db", envOr("OMINULL_DB", "ominull.db"), "Path to SQLite database file")
	adminKey := flag.String("admin-key", envOr("OMINULL_ADMIN_KEY", ""), "Master Admin API Key. Prefer --admin-key-file: every argument of every process is readable by every local account.")
	adminKeyFile := flag.String("admin-key-file", envOr("OMINULL_ADMIN_KEY_FILE", ""), "File whose first line is the admin API key (mode 0600). Preferred over --admin-key, which puts the credential in /proc/<pid>/cmdline and in systemctl show output.")
	binaryDir := flag.String("binary-dir", envOr("OMINULL_BINARY_DIR", "./build"), "Path to directory containing signed package artifacts")
	hubURL := flag.String("hub-url", envOr("OMINULL_HUB_URL", ""), "Public Hub URL for bootstrap scripts (e.g. https://hub.example.invalid)")
	agentHubURL := flag.String("agent-hub-url", envOr("OMINULL_AGENT_HUB_URL", ""), "TLS URL enrolled agents report to; defaults to --hub-url")
	agentVersion := flag.String("agent-version", envOr("OMINULL_AGENT_VERSION", defaultAgentVersion), "Agent version bundled with this hub build (offered to outdated endpoints)")
	tlsListen := flag.String("tls-listen", envOr("OMINULL_TLS_LISTEN", ":9443"), "HTTPS listen address for agent traffic (empty disables TLS)")
	tlsCert := flag.String("tls-cert", envOr("OMINULL_TLS_CERT", ""), "PEM certificate for the HTTPS listener (default: issued by the hub's own CA)")
	tlsKey := flag.String("tls-key", envOr("OMINULL_TLS_KEY", ""), "PEM private key for --tls-cert")
	tlsHosts := flag.String("tls-hosts", envOr("OMINULL_TLS_HOSTS", ""), "Comma-separated extra SANs for the self-issued certificate")
	portalListen := flag.String("portal-listen", envOr("OMINULL_PORTAL_LISTEN", ""), "Plain-HTTP listen address serving only the self-service install portal, e.g. :80 (empty disables)")
	consoleTLSListen := flag.String("console-tls-listen", envOr("OMINULL_CONSOLE_TLS_LISTEN", ""), "Dedicated HTTPS listen address for operator console (e.g. :8443)")
	consoleTLSCert := flag.String("console-tls-cert", envOr("OMINULL_CONSOLE_TLS_CERT", ""), "PEM certificate for the console HTTPS listener")
	consoleTLSKey := flag.String("console-tls-key", envOr("OMINULL_CONSOLE_TLS_KEY", ""), "PEM private key for --console-tls-cert")
	consoleHostname := flag.String("console-hostname", envOr("OMINULL_CONSOLE_HOSTNAME", ""), "Canonical DNS hostname for the operator console (required for WebAuthn RP ID)")
	retentionDays := flag.Int("retention-days", envInt("OMINULL_RETENTION_DAYS", 14), "Days of raw flow telemetry to keep (0 disables pruning)")
	commRetentionDays := flag.Int("comm-retention-days", envInt("OMINULL_COMM_RETENTION_DAYS", 90), "Days of aggregated communication profiles and learned destinations (the novelty memory) to keep (0 disables pruning)")
	alertRetentionDays := flag.Int("alert-retention-days", envInt("OMINULL_ALERT_RETENTION_DAYS", 90), "Days of alerts to keep (0 disables pruning)")
	auditRetentionDays := flag.Int("audit-retention-days", envInt("OMINULL_AUDIT_RETENTION_DAYS", 365), "Days of audit log to keep (0 disables pruning)")
	accessTeam := flag.String("access-team", envOr("OMINULL_ACCESS_TEAM", ""), "Cloudflare Access team name")
	accessAUD := flag.String("access-aud", envOr("OMINULL_ACCESS_AUD", ""), "Cloudflare Access application audience")
	accessAdmin := flag.String("access-bootstrap-admin", envOr("OMINULL_ACCESS_BOOTSTRAP_ADMIN", ""), "Email guaranteed to hold the admin role at startup")
	clientCerts := flag.String("client-certs", envOr("OMINULL_CLIENT_CERTS", "optional"), "Agent client-certificate mode: off, optional, or required")
	setupTokenFile := flag.String("setup-token-file", envOr("OMINULL_SETUP_TOKEN_FILE", "/var/lib/ominull/setup.token"), "Root-only first-run setup token file")
	enableResponse := flag.Bool("enable-unreleased-response", envBool("OMINULL_ENABLE_UNRELEASED_RESPONSE", false), "Enable unreleased response, evidence, terminal, script, and vulnerability routes (disabled by default)")
	terminalMaxDuration := flag.Duration("terminal-max-duration", envDuration("OMINULL_TERMINAL_MAX_DURATION", terminal.DefaultMaxDuration), "Longest a remote shell session may run; each session may ask for less")
	terminalIdleTimeout := flag.Duration("terminal-idle-timeout", envDuration("OMINULL_TERMINAL_IDLE_TIMEOUT", terminal.DefaultIdleTimeout), "End a remote shell session after this long with no activity")
	terminalPerEndpoint := flag.Int("terminal-max-per-endpoint", envInt("OMINULL_TERMINAL_MAX_PER_ENDPOINT", terminal.MaxSessionsPerEndpoint), "Open remote shell sessions allowed per endpoint")
	terminalPerTenant := flag.Int("terminal-max-per-tenant", envInt("OMINULL_TERMINAL_MAX_PER_TENANT", terminal.MaxSessionsPerTenant), "Open remote shell sessions allowed per tenant")
	flag.String("config", configPath, "Package-owned hub environment file")
	flag.Parse()

	resolvedAgentVersion := *agentVersion
	if env := os.Getenv("OMINULL_AGENT_VERSION"); env != "" && *agentVersion == defaultAgentVersion {
		resolvedAgentVersion = env
	}

	fmt.Print(banner)
	log.Printf("[*] Initializing Ominull Multi-Tenant Storage: %s", *dbPath)

	absBinDir, err := filepath.Abs(*binaryDir)
	if err != nil {
		absBinDir = *binaryDir
	}

	store, err := storage.New(*dbPath)
	if err != nil {
		log.Fatalf("[-] Failed to open database: %v", err)
	}
	defer store.Close()

	// The hub holds itself to the same rule its agents do: a credential is
	// never an argument. --admin-key still works, because a deployment that
	// uses it must keep working across an upgrade, but it warns, and every
	// generated unit names a file instead.
	resolvedAdminKey := *adminKey
	if *adminKeyFile != "" {
		key, err := readKeyFile(*adminKeyFile)
		if err != nil {
			log.Fatalf("[-] --admin-key-file %s: %v", *adminKeyFile, err)
		}
		if resolvedAdminKey != "" && resolvedAdminKey != key {
			log.Printf("[!] Both --admin-key and --admin-key-file were given and they differ. The file wins.")
		}
		resolvedAdminKey = key
	} else if resolvedAdminKey != "" {
		log.Printf("[!] The admin key was passed as --admin-key, so it is in this process's command line: readable by any local account through /proc/%d/cmdline and printed by systemctl show. Move it to a 0600 file and pass --admin-key-file.", os.Getpid())
	}
	if resolvedAdminKey == "" {
		log.Fatalf("[-] no admin key configured; install the package-owned admin.key or set --admin-key-file")
	}
	// A fingerprint, not the key. This line used to print the admin credential
	// in full on every start, into a journal that is readable by more accounts
	// than the key is - and into any log shipper pointed at it. The digest is
	// enough to tell one key from another across a rotation, which is the only
	// thing an operator reads it for.
	log.Printf("[+] Admin API key active: %s (fingerprint, not the key)", server.KeyFingerprint(resolvedAdminKey))
	raw, err := store.GetSetting("setup.configuration")
	if err != nil {
		log.Fatalf("[-] reading setup: %v", err)
	}
	var saved configuration.Config
	if dir := os.Getenv("OMINULL_SETUP_DIR"); dir != "" {
		if raw != "" && json.Unmarshal([]byte(raw), &saved) != nil {
			log.Fatal("[-] invalid saved setup configuration")
		}
		if saved.ApplyOnStartup {
			if err := applyWizardSettings(flag.CommandLine, saved); err != nil {
				log.Fatalf("[-] applying setup: %v", err)
			}
		}
		configPath = filepath.Join(dir, "setup")
	}
	setupState, err := store.GetSetting("setup.complete")
	if err != nil {
		log.Fatalf("[-] setup status: %v", err)
	}
	// Only legacy deployments predate explicit proof of the first agent.
	if setupState == "" && !saved.ApplyOnStartup {
		if endpoints, err := store.ListEndpoints(""); err == nil && len(endpoints) > 0 {
			setupState = "true"
			if err := store.SetSetting("setup.complete", setupState); err != nil {
				log.Fatalf("[-] migrating setup status: %v", err)
			}
		}
	}
	if setupState != "true" {
		if err := setup.Ensure(*setupTokenFile); err != nil {
			log.Fatalf("[-] setup token: %v", err)
		}
	}
	// Older package installs kept their non-secret setup in hub.env flags. On
	// the first start after this package is installed, project those flags into
	// the wizard's durable configuration so recovery shows the real deployment
	// instead of an empty form. Never replace a configuration the wizard has
	// already saved, and never copy a credential into the database.
	if strings.TrimSpace(raw) == "" {
		mode := envOr("OMINULL_NETWORK_MODE", "lan")
		agentURL := strings.TrimRight(strings.TrimSpace(*agentHubURL), "/")
		consoleURL := strings.TrimRight(strings.TrimSpace(*hubURL), "/")
		if agentURL == "" {
			agentURL = consoleURL
		}
		tlsMode := envOr("OMINULL_TLS_MODE", "")
		if tlsMode == "" {
			tlsMode = "self-issued"
			if strings.TrimSpace(*tlsCert) != "" || strings.TrimSpace(*tlsKey) != "" {
				tlsMode = "custom"
			}
		}
		legacyConfig := configuration.Config{
			NetworkMode: mode, ConsoleURL: consoleURL, AgentURL: agentURL,
			TLSMode: tlsMode, TLSCertFile: *tlsCert, TLSKeyFile: *tlsKey,
			TLSHosts: splitList(*tlsHosts), ClientCerts: *clientCerts,
			AccessTeam: *accessTeam, AccessAudience: *accessAUD,
			Cloudflare: strings.EqualFold(strings.TrimSpace(mode), "cloudflare"),
		}.Normalized()
		if legacyConfig.ConsoleURL != "" || legacyConfig.AgentURL != "" {
			if err := legacyConfig.Validate(); err != nil {
				log.Printf("[!] Existing hub.env was not copied into setup state because it needs operator review: %v", err)
			} else if encoded, err := json.Marshal(legacyConfig); err != nil {
				log.Printf("[!] Existing hub.env setup state could not be encoded: %v", err)
			} else if err := store.SetSetting("setup.configuration", string(encoded)); err != nil {
				log.Printf("[!] Existing hub.env setup state could not be saved: %v", err)
			}
		}
	}

	clientCertMode, err := server.ParseClientCertMode(*clientCerts)
	if err != nil {
		log.Fatalf("[-] %v", err)
	}

	// Retention runs from here rather than inside the server so it is tied to
	// the store's lifetime, and it prunes once immediately: a hub that has been
	// running without it has the whole backlog to clear, and the disk it is
	// filling does not necessarily have another hour in it.
	retention := retentionPolicy(*retentionDays, *commRetentionDays, *alertRetentionDays, *auditRetentionDays)
	stopRetention := store.StartRetention(retention, time.Hour)
	defer stopRetention()
	log.Printf("[+] Retention: telemetry %dd, communication profiles %dd, alerts %dd, audit %dd, router flows %dd, DNS names %dd, router daily %dd, flow rollups %dd, anomaly counts %dd (0 = keep everything)",
		*retentionDays, *commRetentionDays, *alertRetentionDays, *auditRetentionDays,
		int(retention.RouterFlows.Hours()/24), int(retention.DNSResolutions.Hours()/24), int(retention.RouterDaily.Hours()/24),
		int(retention.FlowRollups.Hours()/24), int(retention.AnomalyCounts.Hours()/24))

	srv := server.New(store, resolvedAdminKey, absBinDir, *hubURL, resolvedAgentVersion)
	srv.SetBuild(version)
	grantStateDir := os.Getenv("OMINULL_GRANT_STATE_DIR")
	if grantStateDir == "" {
		grantStateDir = filepath.Join(filepath.Dir(*dbPath), "grants")
	}
	// After a state restore, raise the epoch floor above what agents have seen.
	var epochFloor int64
	if v := strings.TrimSpace(os.Getenv("OMINULL_GRANT_TRUST_EPOCH_FLOOR")); v != "" {
		if epochFloor, err = strconv.ParseInt(v, 10, 64); err != nil || epochFloor < 0 {
			log.Fatalf("[-] OMINULL_GRANT_TRUST_EPOCH_FLOOR %q is not a whole number", v)
		}
	}
	// A hub that cannot sign does not start: otherwise detector isolations and
	// scheduled runs stop with one log line. A failed deploy swaps back on this.
	signer, err := grants.Open(grants.Config{StateDir: grantStateDir, TrustEpochFloor: epochFloor, RequireKeys: server.HasSignedTrustBundle(store, "default")})
	if err != nil {
		log.Fatalf("[-] Grant signer: %v", err)
	}
	srv.SetResponseAuth(grants.NewClient(signer))
	log.Printf("[+] Grant signer: %s", grantStateDir)
	if version != "" {
		log.Printf("[*] Hub build %s, offering agent %s", version, resolvedAgentVersion)
	}
	srv.SetTerminalLimits(terminal.Limits{MaxDuration: *terminalMaxDuration, IdleTimeout: *terminalIdleTimeout, PerEndpoint: *terminalPerEndpoint, PerTenant: *terminalPerTenant})
	srv.SetTLS(server.TLSOptions{
		Listen:      *tlsListen,
		CertFile:    *tlsCert,
		KeyFile:     *tlsKey,
		Hosts:       splitList(*tlsHosts),
		ClientCerts: clientCertMode,
	})
	if *consoleTLSListen != "" {
		srv.SetConsoleTLS(server.ConsoleTLSOptions{
			Listen:   *consoleTLSListen,
			CertFile: *consoleTLSCert,
			KeyFile:  *consoleTLSKey,
			Hostname: *consoleHostname,
			Hosts:    splitList(*tlsHosts),
		})
	}
	srv.SetAgentHubURL(*agentHubURL)
	srv.SetPortalListen(*portalListen)
	srv.SetSetupPaths(*setupTokenFile, configPath, *dbPath, *adminKeyFile, absBinDir)
	srv.SetResponseEnabled(*enableResponse)
	if err := srv.SetAccess(server.AccessOptions{
		Team:           *accessTeam,
		AUD:            *accessAUD,
		BootstrapAdmin: *accessAdmin,
	}); err != nil {
		log.Fatalf("[-] Cloudflare Access: %v", err)
	}
	go func() {
		if err := srv.Start(*listenAddr); err != nil && err != os.ErrClosed {
			log.Fatalf("[-] Hub server error: %v", err)
		}
	}()

	// --listen may be ":9999" or "127.0.0.1:9999". Pasting "localhost" in front
	// of the second form printed "http://localhost127.0.0.1:9999", a URL nobody
	// can paste anywhere.
	consoleHost := *listenAddr
	if strings.HasPrefix(consoleHost, ":") {
		consoleHost = "localhost" + consoleHost
	}
	if srv.AccessConfigured() {
		admins, err := store.CountAdmins()
		if err != nil {
			log.Fatalf("[-] Counting administrators: %v", err)
		}
		if admins == 0 {
			log.Printf("[!] Cloudflare Access is configured but no operator holds the admin role, so nobody can sign in through it and nobody can grant it from the console. Restart once with --access-bootstrap-admin <your email>.")
		}
		log.Printf("[+] Console sign-in:          Cloudflare Access identity, checked against the operator list (%d administrator(s)), plus the admin key for direct access", admins)
	} else {
		log.Printf("[*] Console sign-in:          admin key only. Behind Cloudflare Access, set --access-team, --access-aud and --access-bootstrap-admin so an operator does not have to type a fleet-wide credential into a browser.")
	}
	log.Printf("[+] Bundled agent release:      v%s (endpoints below this are offered an update)", resolvedAgentVersion)
	log.Printf("[+] Bootstrap script endpoint: http://%s/bootstrap.ps1", consoleHost)
	// The agent URL is what every install command uses for bootstrap, package
	// download, and enrollment; --hub-url remains the compatibility fallback.
	// A value that does not serve this hub produces a command that
	// pipes someone else's error page into a shell, and the operator sees a
	// shell syntax error with nothing pointing at the URL. Checked once here,
	// in the background so a slow or dead public URL cannot delay startup.
	installURL := strings.TrimRight(strings.TrimSpace(*agentHubURL), "/")
	if installURL == "" {
		installURL = strings.TrimRight(strings.TrimSpace(*hubURL), "/")
	}
	if installURL != "" {
		go func(u string) {
			// After the listener is up: when the URL points back at this
			// process, probing sooner races Start and refuses itself.
			time.Sleep(2 * time.Second)
			if srv.PublicURLServesHub() {
				log.Printf("[+] HTTPS agent URL for installs: %s (verified: it answers as this hub)", u)
				return
			}
			log.Printf("[!] Agent URL %s does not answer as this hub does. Install commands are still built from it because split-horizon DNS or NAT hairpin can make a valid address unreachable from the hub. Verify /bootstrap.*, /download/, and /api/v1/enrollment/redeem from an endpoint network; the agent hostname must not return an interactive login page.", u)
		}(installURL)
	}
	log.Printf("[+] Multi-Tenant REST API:    http://%s/api/v1/", consoleHost)
	if *tlsListen != "" {
		agentTarget := *agentHubURL
		if agentTarget == "" {
			agentTarget = *hubURL
		}
		log.Printf("[+] Agent TLS transport:      %s (enrolment writes %q into agent config)", *tlsListen, agentTarget)
		switch clientCertMode {
		case server.ClientCertsRequired:
			log.Printf("[+] Agent authentication:     client certificate required, verified against the hub CA")
		case server.ClientCertsOff:
			log.Printf("[!] Agent authentication:     unique device credential only; direct native mTLS is not an additional proof. Move to --client-certs optional to add certificate proof.")
		default:
			log.Printf("[*] Agent authentication:     unique device credential, with client certificate verified when offered. Set --client-certs required once every endpoint presents one.")
		}
		if agentTarget == "" || !strings.HasPrefix(agentTarget, "https://") {
			log.Printf("[!] Agents are being enrolled against %q, which is not an https:// URL. Telemetry and the API key will cross the network in the clear; set --agent-hub-url to this hub's TLS address.", agentTarget)
		}
	} else {
		log.Printf("[!] TLS listener disabled (--tls-listen is empty): all agent traffic to this hub is in the clear.")
	}
	if *consoleTLSListen != "" {
		log.Printf("[+] Console TLS transport:    %s (dedicated browser listener, HSTS enabled, no client-cert requirement)", *consoleTLSListen)
	}

	// Graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	log.Println("\n[*] Shutting down Ominull Hub gracefully...")
	srv.Close()
}

// retentionPolicy starts from the store's defaults and applies the flags that
// override them. Building the policy from the flags alone left every table
// without a flag - router flows, DNS resolutions, daily router aggregates - at
// zero, which means "keep everything", so they were never pruned.
func retentionPolicy(eventDays, commDays, alertDays, auditDays int) storage.RetentionPolicy {
	p := storage.DefaultRetention()
	p.Events = time.Duration(eventDays) * 24 * time.Hour
	p.CommProfiles = time.Duration(commDays) * 24 * time.Hour
	p.AnomalyAlerts = time.Duration(alertDays) * 24 * time.Hour
	p.AuditLogs = time.Duration(auditDays) * 24 * time.Hour
	return p
}

// The service can save network settings, never its executable, admin key,
// storage, or environment. Explicit command-line flags still take precedence.
func applyWizardSettings(fs *flag.FlagSet, cfg configuration.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	values := map[string]string{
		"hub-url": cfg.ConsoleURL, "agent-hub-url": cfg.AgentURL,
		"tls-cert": cfg.TLSCertFile, "tls-key": cfg.TLSKeyFile,
		"tls-hosts": strings.Join(cfg.TLSHosts, ","), "client-certs": cfg.ClientCerts,
		"access-team": cfg.AccessTeam, "access-aud": cfg.AccessAudience,
	}
	for name, value := range map[string]string{
		"console-hostname": cfg.ConsoleHostname, "console-tls-listen": cfg.ConsoleTLSListen,
		"console-tls-cert": cfg.ConsoleTLSCertFile, "console-tls-key": cfg.ConsoleTLSKeyFile,
	} {
		if value != "" {
			values[name] = value
		}
	}
	fs.Visit(func(f *flag.Flag) { delete(values, f.Name) })
	for name, value := range values {
		if err := fs.Set(name, value); err != nil {
			return err
		}
	}
	return nil
}

func findConfigArg(args []string) string {
	for i, arg := range args {
		if arg == "--config" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(arg, "--config=") {
			return strings.TrimPrefix(arg, "--config=")
		}
	}
	return ""
}

// loadConfigEnv reads the package-owned EnvironmentFile format before flags
// are declared, so a service started only with --config has the same behavior
// as an interactive invocation with explicit flags. It accepts namespaced
// OMINULL_* variables only; shell syntax and command substitution are not
// evaluated.
func loadConfigEnv(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(key, "OMINULL_") {
			continue
		}
		os.Setenv(key, strings.TrimSpace(value))
	}
	return nil
}

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		log.Printf("[!] Ignoring invalid %s value; using %d.", name, fallback)
		return fallback
	}
	return parsed
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		log.Printf("[!] Ignoring invalid %s value; using %s.", name, fallback)
		return fallback
	}
	return parsed
}

func envBool(name string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		log.Printf("[!] Ignoring invalid %s value; using %t.", name, fallback)
		return fallback
	}
	return parsed
}

// readKeyFile takes the first line of a file as a credential, and refuses a file
// any other account can read: a key file that is world-readable is no better
// than the command line it replaced.
func readKeyFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	uid := -1
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid = int(st.Uid)
	}
	if perm := info.Mode().Perm(); !keyFileModeOK(perm, uid) {
		return "", fmt.Errorf("mode is %04o; a credential file must be 0600, or root-owned 0640 for the service group (chmod 600 %s)", perm, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	if key == "" {
		return "", fmt.Errorf("file is empty")
	}
	return key, nil
}

// keyFileModeOK accepts a private file, or the package layout: root-owned and
// readable by the service's group (root:ominull 0640), which the hub reads but
// cannot rewrite. Nothing else may read it, and the group may never write it.
func keyFileModeOK(perm os.FileMode, uid int) bool {
	if perm&0o077 == 0 {
		return true
	}
	return uid == 0 && perm&0o037 == 0
}

// splitList turns a comma-separated flag value into a trimmed, non-empty slice.
func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
