package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ominull/hub/pkg/bootstrap"
)

// The fake SSH checks the transport boundary in memory. Never execute a
// generated installer or save its input, even on a failing test.
func fakePushSSH(t *testing.T, mode string) {
	t.Helper()
	dir := t.TempDir()
	const stub = `#!/bin/bash
set -eu
[[ "$*" == *"-T "*"BatchMode=yes "*"StrictHostKeyChecking=yes "*"-- ops@node "* ]]
[[ "$*" != *fixture* && "$*" != *one_* ]]
IFS= read -r probe
case "$*" in
  *"bash -s") [[ "$probe" == *"/etc/ominull/"*"agent.conf"*"agent.key"* ]]
    if [[ $MODE == ok ]]; then [[ "$*" == *"ops@node bash -s" ]]; else [[ "$*" == *"ops@node sudo -n bash -s" ]]; fi ;;
  *"powershell.exe -NoLogo -NoProfile -NonInteractive -Command -") [[ "$probe" == *'ProgramData'*'agent.conf'*'agent.key'*'client.pfx'* ]] ;;
  *) exit 3 ;;
esac
case "$MODE" in
  service-*)
    if [[ "$*" == *"bash -s" ]]; then
      : > agent.conf
      { printf '%s\n' "hostname() { echo Node; }; set -eu; for f in $PWD/${probe#*/etc/ominull/}"; cat; } | bash -s
    else
      { printf '%s\n' "try { \$ErrorActionPreference='Stop'; [Console]::WriteLine${probe#*\[Console\]::WriteLine}"; cat; } | "$FAKE_PWSH" -NoLogo -NoProfile -NonInteractive -Command -
    fi
    exit ;;
  exists) echo OMINULL_EXISTS; exit 1 ;;
  refused) echo fixture-secret >&2; exit 255 ;;
esac
echo OMINULL_READY:Node
IFS= read -r code
body=$(cat)
[[ "$code" == one_* && "$body" == *'ominull-verify'* && "$body" != *"$code"* && "$body" != *fixture-admin* ]]
echo "fixture-secret $code" >&2
case "$MODE" in
  dropped) exit 0 ;;
  failed|cleanup) echo "fixture-secret $code"; exit 1 ;;
esac
echo OMINULL_DONE
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("MODE", mode)
	t.Chdir(dir)
	t.Setenv("COMPUTERNAME", "Node")
	t.Setenv("TERM", "dumb")
}

type pushCase struct {
	mode, platform, wantErr string
	posts, deletes          int32
}

const fixtureProfileID = "enr_0123456789abcdef0123456789abcdef"

func TestWindowsPushService(t *testing.T) {
	pwsh := os.Getenv("OMINULL_PWSH")
	if pwsh == "" {
		var err error
		if pwsh, err = exec.LookPath("pwsh"); err != nil {
			t.Skip("requires pwsh to simulate Windows redirected stdin")
		}
	}
	t.Setenv("FAKE_PWSH", pwsh)
	checkPush(t, []pushCase{
		{"service-ok", "windows", "", 1, 0}, {"service-failure", "windows", "revoked", 1, 1},
	})
}

func TestEnrolPush(t *testing.T) {
	checkPush(t, []pushCase{
		{"ok", "linux", "", 1, 0}, {"ok", "windows", "", 1, 0},
		{"service-ok", "linux", "", 1, 0}, {"service-failure", "linux", "revoked", 1, 1},
		{"exists", "linux", "identity", 0, 0}, {"refused", "windows", "SSH", 0, 0},
		{"collision", "windows", "already", 0, 0}, {"failed", "linux", "revoked", 1, 1},
		{"dropped", "windows", "revoked", 1, 1}, {"invalid", "linux", "revoked", 1, 1},
		{"insecure", "windows", "revoked", 1, 1}, {"cleanup", "linux", fixtureProfileID, 1, 1},
		{"redirect", "linux", "invitation", 1, 0}, {"error", "windows", "invitation", 1, 0},
	})
}

func checkPush(t *testing.T, cases []pushCase) {
	const id = fixtureProfileID
	const code = "one_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range cases {
		t.Run(tc.mode+"-"+tc.platform, func(t *testing.T) {
			fakePushSSH(t, tc.mode)
			var posts, deletes atomic.Int32
			tenant, site, role := "default", "site", "server"
			args := []string{"push", "--platform", tc.platform}
			if tc.mode == "ok" {
				tenant, site, role = "client", "", "workstation"
			} else {
				args = append(args, "--tenant-id", "client", "--location", site, "--role", role)
			}
			endpoint := tc.platform + "-node"
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-API-Key") != "fixture-admin" || r.Header.Get("X-Tenant-ID") != "client" {
					t.Error("missing admin or tenant context")
				}
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET /api/v1/endpoints":
					if tc.mode == "collision" {
						fmt.Fprintf(w, `[{"id":%q}]`, endpoint)
					} else {
						fmt.Fprint(w, "null")
					}
				case "POST /api/v1/enrolment/script":
					posts.Add(1)
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["tenant_id"] != "client" ||
						body["location_id"] != site || body["role"] != role || body["kind"] != "invitation" ||
						body["platform"] != tc.platform || body["endpoint_id"] != nil || body["max_uses"] != float64(1) {
						t.Error("bad invitation scope")
					}
					if tc.mode == "redirect" {
						http.Redirect(w, r, "/leak", 307)
						return
					}
					if tc.mode == "error" {
						http.Error(w, "fixture-secret", 400)
						return
					}
					opts := bootstrap.Options{HubURL: "https://hub.example.test", EnrollmentCode: code}
					if tc.mode == "insecure" {
						opts.HubURL = "http://hub.example.test"
					}
					render := bootstrap.GenerateBash
					if tc.platform == "windows" {
						render = bootstrap.GeneratePowerShell
					}
					script := render(opts)
					if strings.HasPrefix(tc.mode, "service-") {
						// Substitute the OS-dependent install with an inert service fixture.
						script = serviceFixture(tc.platform, code)
					}
					if tc.mode == "invalid" {
						script = ""
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"platform": tc.platform, "profile_id": id, "enrollment_code": code, "script": script})
				case "DELETE /api/v1/enrollment/profiles?id=" + id:
					deletes.Add(1)
					if tc.mode == "cleanup" {
						http.Redirect(w, r, "/leak", 307)
						return
					}
					fmt.Fprintf(w, `{"revoked":%q}`, id)
				default:
					t.Error("unexpected request or followed redirect")
					w.WriteHeader(404)
				}
			}))
			defer ts.Close()
			c := &APIClient{cfg: CLIConfig{HubURL: ts.URL, APIKey: "fixture-admin", JSONOutput: true, TenantID: tenant}, httpClient: ts.Client()}

			if tc.platform == "linux" && tc.mode != "ok" {
				args = append(args, "--sudo")
			}
			var err error
			out := captureStdout(t, func() error { err = c.cmdEnrol(append(args, "ops@node")); return nil })
			msg := fmt.Sprint(err)
			if strings.Contains(out+msg, "fixture-") || strings.Contains(out+msg, code) || strings.Contains(out+msg, "ominull-verify") {
				t.Fatal("installer or credentials leaked")
			}
			if tc.wantErr == "" {
				if err != nil || !strings.Contains(out, endpoint) || !strings.Contains(out, "unchecked") {
					t.Fatalf("result %s %v", out, err)
				}
			} else if err == nil || !strings.Contains(msg, tc.wantErr) || out != "" {
				t.Errorf("result %s %v, wanted %q", out, err, tc.wantErr)
			}
			if posts.Load() != tc.posts || deletes.Load() != tc.deletes {
				t.Errorf("issued %d revoked %d", posts.Load(), deletes.Load())
			}
		})
	}
}

func serviceFixture(platform, code string) string {
	if platform == "linux" {
		return `#!/bin/bash
HUB_URL='https://hub.example.test'
ENROLLMENT_CODE='` + code + `'
[[ $ENROLLMENT_CODE == one_* ]]
cat <<END
fixture-secret
END
systemctl() { [[ $MODE == service-ok ]]; }
systemctl is-active --quiet ominull-agent.service`
	}
	return `# Windows
$HubURL = 'https://hub.example.test'
$EnrollmentCode = '` + code + `'
if ($EnrollmentCode -notlike 'one_*') { throw 'missing code' }
Write-Host @'
fixture-secret
'@
function Get-Service {
    @{ Status = if ($env:MODE -eq 'service-ok') { 'Running' } else { 'Stopped' } }
}

if ((Get-Service -Name ominulld).Status -ne 'Running') { throw 'service failed' }`
}

func TestEnrolPushRejectsUnsafeInput(t *testing.T) {
	// No request or SSH is needed to reject these arguments.
	c := newAPIClient(CLIConfig{HubURL: defaultHubURL, TenantID: "client", APIKey: "fixture-admin"})
	fakePushSSH(t, "refused")
	for _, args := range []string{
		"linux", "linux host1 host2", "linux host -- command", "linux -- -option",
		"linux user:password@host", "linux host,other", "linux host;command", "linux *",
		"linux --password fixture-secret host", "windows --sudo host", "unsupported host",
	} {
		err := c.cmdEnrol(strings.Fields("push --platform " + args))
		if err == nil || !strings.HasPrefix(err.Error(), "use enrol push") {
			t.Errorf("unsafe arguments reached transport or returned unexpected error")
		}
	}
	for _, raw := range []string{"http://hub.example.test", "http://localhost.example.test", "https://user@hub.example.test", "http://127.0.0.1/?key=fixture-secret"} {
		c.cfg.HubURL = raw
		err := c.cmdEnrol([]string{"push", "--platform", "linux", "node"})
		if err == nil || !strings.HasPrefix(err.Error(), "use an HTTPS hub") || strings.Contains(err.Error(), "fixture-secret") {
			t.Error("unsafe hub URL was accepted or exposed")
		}
	}
}
