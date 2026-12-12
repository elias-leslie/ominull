package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
)

// Keep the same authenticated connection from the identity check through
// install. Read the invitation as data, outside shell history and PowerShell
// script blocks. Only the ready and completion records cross back to the CLI.
const linuxProbe = `set -eu; (( EUID == 0 )) || exit 1; ` +
	`for f in /etc/ominull/{agent.conf,agent.key,client.key,client.crt}; do ` +
	`if [[ "$f" == */agent.conf && -f "$f" && ! -L "$f" && ! -s "$f" ]]; then continue; fi; ` +
	`if [[ -e "$f" || -L "$f" ]]; then echo OMINULL_EXISTS; exit 1; fi; done; ` +
	`echo "OMINULL_READY:$(hostname)"; IFS= read -r ENROLLMENT_CODE || exit 1`

// -Command - parses one statement at a time. Read the whole installer before
// running it so here-strings, parse errors and terminating errors work normally.
const windowsProbe = `try { $ErrorActionPreference='Stop'; ` +
	`if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 1 }; ` +
	`foreach ($dir in 'C:\ProgramData\Ominull','C:\Program Files\Ominull') { foreach ($file in 'agent.conf','agent.key','client.pfx') { if (Test-Path -LiteralPath "$dir\$file") { 'OMINULL_EXISTS'; exit 1 } } }; ` +
	`[Console]::WriteLine('OMINULL_READY:'+$env:COMPUTERNAME); $EnrollmentCode=[Console]::ReadLine(); if (!$EnrollmentCode) { exit 1 }; ` +
	`& ([scriptblock]::Create([Console]::In.ReadToEnd())) *> $null; exit 0 } catch { exit 1 }`

var (
	sshTarget = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	readyHost = regexp.MustCompile(`^OMINULL_READY:([a-zA-Z0-9][a-zA-Z0-9._-]*)$`)
	profileID = regexp.MustCompile(`^enr_[0-9a-f]{32}$`)
	pushCode  = regexp.MustCompile(`^one_[0-9a-f]{64}$`)
)

func (c APIClient) enrolPush(args []string) error {
	fs := flag.NewFlagSet("enrol push", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	platform := fs.String("platform", "", "linux or windows")
	sudo := fs.Bool("sudo", false, "use sudo -n on Linux")
	fs.StringVar(&c.cfg.TenantID, "tenant-id", c.cfg.TenantID, "tenant")
	site := fs.String("location", "", "site")
	role := fs.String("role", "workstation", "role")
	if fs.Parse(args) != nil || fs.NArg() != 1 || !sshTarget.MatchString(fs.Arg(0)) ||
		(*platform != "linux" && *platform != "windows") || (*sudo && *platform != "linux") ||
		strings.TrimSpace(*role) == "" || strings.TrimSpace(c.cfg.TenantID) == "" ||
		strings.ContainsAny(*site+*role+c.cfg.TenantID, "\r\n\x00") {
		return errors.New("use enrol push --platform linux|windows [--location SITE] [--role ROLE] [--tenant-id ID] [--sudo] [user@]HOST")
	}
	u, err := url.Parse(c.cfg.HubURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") || hubSafe(c.cfg.HubURL) != nil {
		return errors.New("use an HTTPS hub URL or HTTP on loopback")
	}
	if c.cfg.APIKey == "" {
		return errors.New("missing hub API key. Check --api-key-file")
	}
	hc := *c.httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.httpClient = &hc

	shell, probe := "bash -s", linuxProbe
	if *sudo {
		shell = "sudo -n bash -s"
	}
	if *platform == "windows" {
		shell, probe = "powershell.exe -NoLogo -NoProfile -NonInteractive -Command -", windowsProbe
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, "ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
		"-oVerifyHostKeyDNS=no", "-oClearAllForwardings=yes", "-oForwardAgent=no", "-oControlPath=none",
		"--", fs.Arg(0), shell)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer out.Close()
	if cmd.Start() != nil {
		return errors.New("could not start OpenSSH. Check that ssh is installed")
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = in.Close()
			_ = out.Close()
			_ = cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(out)
	_, err = fmt.Fprintln(in, probe)
	if err != nil || !lines.Scan() {
		return errors.New("SSH preflight failed. Check the known host, login, platform and administrator access")
	}
	if lines.Text() == "OMINULL_EXISTS" {
		return errors.New("the host has Ominull identity files. Check its existing enrollment before recovery")
	}
	ready := readyHost.FindStringSubmatch(lines.Text())
	if ready == nil {
		return errors.New("unexpected SSH reply. Check the hostname and shell startup output")
	}
	endpoint := *platform + "-" + strings.TrimRight(strings.ToLower(ready[1]), "-._")
	if len(endpoint) > 63 {
		return errors.New("hostname is too long for a unique endpoint ID")
	}
	id, input, err := c.pushInvitation(endpoint, *platform, *site, *role)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(in, input)
	_ = in.Close()
	done := lines.Scan() && lines.Text() == "OMINULL_DONE"
	_, _ = io.Copy(io.Discard, out)
	if cmd.Wait() != nil || writeErr != nil || !done {
		return c.pushFailed(id, "installation unconfirmed. Check "+endpoint+" on the hub and the host before retrying")
	}
	c.printOutput(map[string]string{"endpoint_id": endpoint, "installer": "completed", "heartbeat": "unchecked", "telemetry": "unchecked"}, func() {
		fmt.Printf("Installer completed for %s. Check the first heartbeat and telemetry in the console.\n", endpoint)
	})
	return nil
}

func (c *APIClient) pushInvitation(endpoint, platform, site, role string) (id, input string, err error) {
	raw, err := c.doRequest(http.MethodGet, "/api/v1/endpoints", nil)
	var endpoints []struct{ ID string }
	if err != nil || json.Unmarshal(raw, &endpoints) != nil {
		return "", "", errors.New("could not check existing hub identities. Check hub access")
	}
	for _, ep := range endpoints {
		if ep.ID == "" {
			return "", "", errors.New("incomplete endpoint list. Check hub access")
		}
		if strings.EqualFold(ep.ID, endpoint) {
			return "", "", fmt.Errorf("%s already exists on the hub. Check its enrollment before recovery", endpoint)
		}
	}
	// Never pin endpoint_id. Explicit pins are for identity recovery.
	body := map[string]any{
		"kind": "invitation", "max_uses": 1, "platform": platform,
		"tenant_id": c.cfg.TenantID, "location_id": site, "role": role,
	}
	raw, status, err := c.doRequestWith(http.MethodPost, "/api/v1/enrolment/script", body, nil)
	var invite struct {
		Platform, Script string
		Profile          string `json:"profile_id"`
		Code             string `json:"enrollment_code"`
	}
	decodeErr := json.Unmarshal(raw, &invite)
	if status == 0 {
		return "", "", fmt.Errorf("lost contact with the hub. Check enrollment profiles for %s and revoke any unused invitation", endpoint)
	}
	if err != nil || !profileID.MatchString(invite.Profile) {
		return "", "", fmt.Errorf("could not confirm the invitation for %s (HTTP status %d). Check enrollment profiles and revoke any unused invitation", endpoint, status)
	}
	assignment, hub := "ENROLLMENT_CODE=", "HUB_URL="
	if platform == "windows" {
		assignment, hub = "$EnrollmentCode = ", "$HubURL = "
	}
	literal := "\n" + assignment + "'" + invite.Code + "'\n"
	if decodeErr != nil || invite.Platform != platform || !pushCode.MatchString(invite.Code) ||
		!strings.Contains(invite.Script, literal) || strings.Count(invite.Script, invite.Code) != 1 ||
		!strings.Contains(invite.Script, "\n"+hub+"'https://") {
		return "", "", c.pushFailed(invite.Profile, "invalid installer. Check the hub version and HTTPS agent URL")
	}
	script := strings.Replace(invite.Script, literal, "\n", 1)
	if platform == "linux" {
		script = "{\n" + script + "\n} </dev/null >/dev/null 2>&1\necho OMINULL_DONE"
	} else {
		script += "\n[Console]::WriteLine('OMINULL_DONE')"
	}
	return invite.Profile, invite.Code + "\n" + script, nil
}

func (c *APIClient) pushFailed(id, reason string) error {
	raw, err := c.doRequest(http.MethodDelete, "/api/v1/enrollment/profiles?id="+id, nil)
	var result struct{ Revoked string }
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Revoked != id {
		return fmt.Errorf("%s. Could not confirm revocation. Check and revoke invitation %s", reason, id)
	}
	return errors.New(reason + ". Invitation revoked")
}
