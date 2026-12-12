package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ominull/hub/pkg/configuration"
)

func TestPackagedWizardSettingsLeaveServicePathsAndExplicitFlagsAlone(t *testing.T) {
	fs := flag.NewFlagSet("hub", flag.ContinueOnError)
	for _, name := range []string{"hub-url", "agent-hub-url", "tls-cert", "tls-key", "tls-hosts", "client-certs",
		"access-team", "access-aud", "console-hostname", "console-tls-listen", "binary-dir", "admin-key-file"} {
		fs.String(name, "package", "")
	}
	if err := fs.Parse([]string{"--client-certs=required"}); err != nil {
		t.Fatal(err)
	}
	cfg := configuration.Config{ConsoleURL: "https://console.test", AgentURL: "https://agent.test",
		TLSHosts: []string{"agent.test", "console.test"}, ClientCerts: "optional"}.Normalized()
	if err := applyWizardSettings(fs, cfg); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"binary-dir": "package", "admin-key-file": "package", "console-tls-listen": "package",
		"client-certs": "required", "console-hostname": "console.test", "agent-hub-url": cfg.AgentURL,
		"tls-hosts": "agent.test,console.test",
	} {
		if got := fs.Lookup(name).Value.String(); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// A key file is the alternative to putting the admin credential in the command
// line, where every local account can read it. It is only an improvement if the
// file itself is not readable by every local account, so a loose mode is
// refused rather than quietly accepted.
func TestAKeyFileMustNotBeReadableByAnyoneElse(t *testing.T) {
	dir := t.TempDir()

	tight := filepath.Join(dir, "admin.key")
	if err := os.WriteFile(tight, []byte("s3cret-admin-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := readKeyFile(tight)
	if err != nil {
		t.Fatalf("a 0600 key file should be accepted: %v", err)
	}
	if key != "s3cret-admin-key" {
		t.Fatalf("got %q, want the first line with no trailing newline", key)
	}

	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o666} {
		loose := filepath.Join(dir, "loose.key")
		if err := os.WriteFile(loose, []byte("s3cret-admin-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := readKeyFile(loose); err == nil {
			t.Fatalf("mode %04o lets another account read the admin key; it should be refused", mode)
		}
		os.Remove(loose)
	}
}

// An empty file is a misconfiguration that would otherwise start the hub with an
// empty admin key, which authenticates nothing and refuses everyone.
func TestAnEmptyKeyFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.key")
	if err := os.WriteFile(path, []byte("\n   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(path); err == nil {
		t.Fatal("an empty key file should be refused, not used as an empty key")
	}
}

// Only the first line is the credential: an operator who keeps the admin key on
// line 1 and a note or a second key below it must not get both.
func TestOnlyTheFirstLineIsTheKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.key")
	if err := os.WriteFile(path, []byte("first-line-key\nsecond-line-tenant-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := readKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if key != "first-line-key" {
		t.Fatalf("got %q, want only the first line", key)
	}
}

func TestRetentionPolicyKeepsDefaultsForTablesWithoutAFlag(t *testing.T) {
	p := retentionPolicy(14, 14, 30, 365)
	if p.RouterFlows <= 0 || p.DNSResolutions <= 0 || p.RouterDaily <= 0 {
		t.Fatalf("tables without a flag are left unpruned: router flows %v, DNS resolutions %v, router daily %v", p.RouterFlows, p.DNSResolutions, p.RouterDaily)
	}
	if p.Events != 14*24*time.Hour || p.AuditLogs != 365*24*time.Hour {
		t.Fatalf("flag values not applied: events %v audit %v", p.Events, p.AuditLogs)
	}
}

// The package installs admin.key as root:ominull 0640 so the hub can read it
// but not rewrite it. Group read is accepted only on a root-owned file.
func TestKeyFileModeAllowsOnlyTheRootOwnedPackageLayout(t *testing.T) {
	for _, tc := range []struct {
		perm os.FileMode
		uid  int
		ok   bool
	}{
		{0o600, 998, true}, {0o400, 0, true}, {0o640, 0, true}, {0o440, 0, true},
		{0o640, 998, false}, {0o660, 0, false}, {0o644, 0, false}, {0o604, 0, false}, {0o650, 0, false}, {0o640, -1, false},
	} {
		if got := keyFileModeOK(tc.perm, tc.uid); got != tc.ok {
			t.Errorf("mode %04o uid %d: got %t, want %t", tc.perm, tc.uid, got, tc.ok)
		}
	}
}
