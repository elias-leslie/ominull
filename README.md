# Ominull

Ominull is a self-hosted endpoint telemetry, detection, and bounded containment
hub for Linux and Windows devices. A single Go hub embeds the operator console
and SQLite store; native agents collect socket telemetry and enforce host
isolation without placing the hub in the network forwarding path or depending on
a cloud control plane.

- **Interactive project walkthrough (illustrated, synthetic):**
  [elias-leslie.github.io/portfolio/#demo](https://elias-leslie.github.io/portfolio/#demo)
- **Supported artifacts:** Debian-family Linux hub `.deb`, Linux agent `.deb`,
  and Windows agent `.msi`.

![Ominull console in demo mode, showing a synthetic fleet](docs/images/ominull-console-demo.png)

*Embedded console in demo mode (`?demo=true`) with a synthetic fleet showing
online, offline, quarantined, and agentless devices, credential/certificate
posture, exposure counts, and response lock state; no live hosts or real
addresses.*

## Security and architectural highlights

- **Separated trust fabrics.** Agent transport mTLS (`:9443`), console TLS
  (`:8443`, with optional native OIDC or Cloudflare Access), per-tenant Ed25519
  response grants ([`hub/pkg/grants`](hub/pkg/grants/)), and ECDSA P-256 release signing
  ([`agent/include/release_key.h`](agent/include/release_key.h),
  [`hub/pkg/response/trust.go`](hub/pkg/response/trust.go)) are kept distinct.
  Transport authentication never authorizes endpoint actions. Agents pin hub
  response keys only from a release-signed trust bundle, verify every
  disruptive grant locally before execution, and enforce a host-local
  `--capability-ceiling` that overrides the hub. See
  [trust fabric](docs/TRUST_FABRIC.md) and the
  [response threat model](docs/RESPONSE_THREAT_MODEL_AND_TRUSTED_ORIGIN.md).
- **Signal-focused detection with an unexemptable floor.** Findings are classed
  into `page`, `record`, and `digest`
  ([`hub/pkg/detector/class.go`](hub/pkg/detector/class.go)). Detection
  thresholds, vendor lists, and unified expected rules live as audited hub data
  ([`hub/pkg/storage/detection_tuning.go`](hub/pkg/storage/detection_tuning.go),
  [`hub/pkg/storage/expected_rules.go`](hub/pkg/storage/expected_rules.go)),
  while safety-critical floor checks—high-confidence IP and DNS threat-intel
  matches, decoy address and canary DNS tripwires, sensitive-port egress,
  port/lateral sweeps, and lab escape—cannot be loosened past code invariants
  ([`hub/pkg/detector/floor.go`](hub/pkg/detector/floor.go)) and are verified
  by a synthetic floor drill
  ([`hub/pkg/detector/drill.go`](hub/pkg/detector/drill.go)). Upload and
  beaconing detectors cover first-contact bulk uploads, per-runtime upload
  baselines, and periodic interval dispersion (median absolute deviation over
  median in [`hub/pkg/detector/beacon.go`](hub/pkg/detector/beacon.go)).
- **Recoverable host containment.** Linux isolation swaps `iptables`/`ip6tables`
  chains atomically; Windows isolation updates Windows Filtering Platform
  filters in user-mode transactions
  ([`agent/windows/wfp_user.c`](agent/windows/wfp_user.c)) with a standalone
  recovery tool that clears Ominull filters without the agent. Isolation state
  persists across agent restarts, carries its signed allow-list baseline inside
  the grant, preserves a path back to the hub, and falls back to an awake-time
  dead-man release when the hub is unreachable.
- **Native telemetry plus passive gateway visibility.** The Linux agent runs an
  embedded eBPF CO-RE UDP collector
  ([`agent/linux/bpf/udp.bpf.c`](agent/linux/bpf/udp.bpf.c)) through libbpf
  alongside TCP socket counters; the Windows agent reads kernel network ETW
  events for UDP and TCP counters. An optional
  [router collector](scripts/router/README.md) forwards dnsmasq leases,
  conntrack flows, and DNS observations from an OpenWrt-style gateway so
  agentless devices still appear in inventory, topology, and DNS tripwire
  checks without putting the hub inline.
- **Signature-verified packaging and supply-chain boundaries.** Native `.deb`
  and `.msi` packages ship with SHA-256 digests and detached ECDSA P-256
  signatures checked by bootstrap installers, Windows self-update, and Linux
  operator rollouts before package managers run. Agent hub-input parsing and
  signature verification compile into a static Rust library
  ([`agent/hubinput`](agent/hubinput/Cargo.toml)) linked into the C agents.
- **Modular remote response.** Forensic collection, supervised scripts,
  maintenance packages, remote terminal, and native remote screen sessions run
  only under signed, time-limited grants recorded in the audit log and are
  isolated from detection code (`TestDetectionDoesNotDependOnRemoteAdmin`).

## Architecture and repository layout

Supported products are the Debian-family Linux hub `.deb`, Linux agent `.deb`,
and Windows agent `.msi`. macOS and earlier retired paths are outside the
supported release; Git history records what was cut and why.

| Path | Role |
|---|---|
| [`hub/`](hub/) | Go hub (`ominull-hub`), operator CLI (`ominullctl`), release signer, embedded web console, SQLite storage, detection engine, grant signing, and trust fabric |
| [`agent/`](agent/) | C Linux/Windows endpoint agents, embedded Linux eBPF CO-RE program ([`agent/linux/bpf/udp.bpf.c`](agent/linux/bpf/udp.bpf.c)), Windows WFP user-mode module ([`agent/windows/wfp_user.c`](agent/windows/wfp_user.c)), and Rust static hub-input/signature verifier ([`agent/hubinput/`](agent/hubinput/)) |
| [`screen/`](screen/) | Rust helper, wire protocol, and native desktop viewer for grant-authorized remote screen sessions |
| [`packages/`](packages/) | Script catalog for supervised Linux and Windows maintenance and compliance packages |
| [`packaging/`](packaging/) | Debian `.deb` and Windows `.msi` package definitions and maintainer scripts |
| [`scripts/`](scripts/) | Build, signing, package lifecycle verification, hub deployment, Linux agent rollout, and optional OpenWrt router collector ([`scripts/router/README.md`](scripts/router/README.md)) |
| [`docs/`](docs/) | Operations/project guide, trust fabric, threat model, agent egress design, production readiness evidence, release runbook, and architectural audit |

## AI-agent session attribution and Linux lab demonstration

When developers run autonomous coding agents on Linux hosts, process-level
telemetry alone often collapses multiple concurrent sessions into the same
binary or child shell. Ominull adds session-level attribution and bounded
egress policy documented in [`docs/AGENT_EGRESS.md`](docs/AGENT_EGRESS.md).

### How attribution and policy work

- **Lineage across privilege boundaries.** The Linux agent walks kernel process
  ancestry from the connecting process upward—crossing user boundaries so
  `sudo curl` stays attributed to its originating agent—until it matches an
  installed agent binary (`kLinuxAgentBinaries` in
  [`agent/include/process_lineage_linux.h`](agent/include/process_lineage_linux.h))
  and reads the session window identifier, tagging flows as `<tool>:<window>`
  (with a window-only fallback when no recognized agent binary sits above the
  process).
- **Audited `observe` and `enforce` rules.** Rules live in
  `DetectionTuning.agent_egress_policy` (`allow`, `flag`, or `block`, first
  match wins). In `observe` mode (the default), Traffic rows show what a rule
  would flag or block without mutating the endpoint. In `enforce` mode, flag
  rules emit low-severity record-class findings (rate-limited to one per
  machine, session, rule, and destination per hour; never paging) and block
  rules push to opted-in lab endpoints.
- **Exclusive-cgroup enforcement.** On Linux, the agent applies block rules in
  atomic `OUTPUT` chains (`OMINULL_SESS_A` / `OMINULL_SESS_B` in
  [`agent/include/session_block_linux.h`](agent/include/session_block_linux.h))
  using `-m cgroup --path`. A rule holds only when the session owns an
  exclusive cgroup with no child groups and no unrelated processes; shared
  scopes (such as a login `sshd` scope or a window running two agent tools) are
  refused and reported on the endpoint view and audit log rather than blocking
  bystanders. When no block rules apply to a machine, the agent runs no `/proc`
  scans or firewall calls after startup.
- **Scoped block guardrails.** Block rules must specify public address ranges
  no wider than `/8` (IPv4) or `/32` (IPv6), sit above allow/flag rules, and
  stay within a 32-entry firewall cap. The hub permits blocking only on
  lab-designated endpoints (`egressBlockTargetsLab`) and re-checks on every
  heartbeat so a host leaving the lab drops its blocks automatically.

### Linux lab demonstration (`docs/AGENT_EGRESS.md`, 2026-11-08)

Demonstrated on a Linux lab VM with real Codex sessions in tmux cgroup scopes:

- The blocked session's Codex and `curl` traffic to the targeted address range
  was refused within one heartbeat, while a second session and a process
  outside any session still reached the same address.
- Other destinations remained reachable from the blocked session.
- A window running no recognized agent binary and a rule targeting a window
  identifier alone both held.
- Moving an outside process into the session's cgroup caused the agent to lift
  the block rules cleanly and record the refusal note; removing that process
  restored the rules.
- **Unverified case:** Blocking live Claude Code was not proven on that VM
  because its virtual CPU lacked SSE4.2 (the binary goes through the same code
  path, but was not exercised live there).

## Safe limits and explicit non-claims

- **Telemetry coverage.** Flow records are bounded observation evidence, not
  packet capture or proof of complete network visibility. An accepted send is
  not proof of delivery, and neither platform claims every offload or
  alternative kernel I/O path. Linux UDP collection requires readable kernel
  BTF and BPF attach permission (reporting `unavailable` otherwise) and sees
  only its own network namespace. Windows ETW counts unknown event layouts as
  loss and drops/counts IPv6 link-local observations because ETW omits
  interface scope. See [collection limits](docs/project-guide.md).
- **Agent attribution boundaries.** Session attribution is attribution, not
  cryptographic authentication: it is designed to observe and limit
  operator-run agents, not contain a hostile process with local control. A
  process that scrubs its environment, mimics an installed path, or moves out
  of its cgroup (`systemd-run`, `docker run`) escapes attribution or blocking.
  Sessions started after the last heartbeat are not blocked until the next one;
  cold storage retains hourly totals without session identifiers; remote
  actions over `ssh` carry no local session ID on the remote host; blocking
  applies only to Linux agents (`1.8.122+`) in the lab block list; Windows
  agents do not report sessions.
- **Containment and trust boundaries.** Agents refuse gated actions until a
  release-signed trust bundle is pinned. Isolation allow lists hold at most 32
  entries (ranges no wider than `/8` IPv4 or `/32` IPv6); port- or
  direction-scoped allow rules are withheld because agent enforcement filters
  addresses. Under isolation, DNS reaches only resolvers named in the signed
  baseline or allow list; DNS tunneling through an allowed resolver is not
  closed. If the hub becomes unreachable, the awake-time dead-man timer lifts
  isolation after 5 minutes (unattended/detector) or 12 hours
  (operator-requested), and local root/administrator can always clear filters
  directly.
- **Field evidence still open.** Clean Ubuntu 24.04 and Windows 11 lab VMs have
  verified package install, upgrade, certificate renewal, clock-skew recovery,
  and isolation/release flows; public hosted DNS/identity routing, Windows
  OpenSSH push, and a full elapsed 12-hour offline dead-man wait remain listed
  in [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md#release-evidence-still-needed).

## Measured performance benchmarks

All figures below are local synthetic or fixture measurements, not live fleet
claims. See [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md#performance-evidence)
for workload details and retention trade-offs.

| Workload | Before | After | Source / benchmark |
| --- | ---: | ---: | --- |
| First-seen destination lookup (100,000 synthetic profiles) | ~21 ms | ~11 µs | `BenchmarkFirstSeenDestination` ([`destination_history_test.go`](hub/pkg/storage/destination_history_test.go)) |
| Baseline policy resolution (1,000 unrelated policies) | 9.0 ms | 27 µs | `BenchmarkBaselineResolution` ([`baseline_resolution_performance_test.go`](hub/pkg/storage/baseline_resolution_performance_test.go)) |
| Busy listener hot storage (1 simulated day, 92,160 samples) | 49.27 MiB | 1.14 MiB | `BenchmarkServedTelemetryDay` ([`served_flows_test.go`](hub/pkg/storage/served_flows_test.go)); target ≤15 MiB |
| Ingest 92,160 listener samples (2,880 uploads, zero drops) | 8.33 s | 1.34 s | Local telemetry fixture ([`PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md#performance-evidence)) |
| Uncached conversation query | 524.5 ms | 17.8 ms | Local telemetry fixture; target <250 ms |
| Cold analytics (400,896 physical rows) | 496 ms | 278 ms | Local telemetry fixture; target <500 ms |
| Console asset table (1,007 assets) | — | 100 mounted rows | Virtualized table; target ≤100 rows, <250 ms |

Reproduce the Go storage benchmarks locally:

```bash
cd hub && go test ./pkg/storage -run '^$' -bench 'BenchmarkFirstSeenDestination|BenchmarkBaselineResolution|BenchmarkServedTelemetryDay'
```

## Installation and enrollment

Signed binaries are not published on GitHub Releases. To run your own fleet,
build from source, pin your ECDSA P-256 release public key in both
[`agent/include/release_key.h`](agent/include/release_key.h) and
`ReleasePublicKeyPEM` in [`hub/pkg/response/trust.go`](hub/pkg/response/trust.go),
build the packages with `scripts/build-packages.sh`, and sign them with
`scripts/sign-release.sh` using `OMINULL_SIGNING_KEY`.

### Install the hub

Install the signed hub package (with bundled signed agent packages) on a
Debian-family systemd host or private cloud VM, replacing `RELEASE_VERSION`
with your package version:

```bash
sudo apt install ./ominull-hub_RELEASE_VERSION_amd64.deb
sudo ominullctl setup-token
```

Open `http://127.0.0.1:9999/setup` locally or over a private port forward,
enter the one-use token, and complete **Preflight**, **Network**, **Security**,
**Install agent**, and **Verify**. **Verify** checks for both an authenticated
native heartbeat and recent stored traffic from that same machine—an empty
ping or transport test does not complete setup. Hub database, grant keys
(`/var/lib/ominull/grants`), device PKI, release artifacts, and backups have
separate persistence boundaries and survive upgrades or hub purge.

LAN operation is the default network mode; native OIDC and Cloudflare Tunnel +
Access are optional console identity paths (agent transport requires its own
non-interactive route).

### Enroll agents and sign trust bundles

From **Assets → Install agent**, choose one of three routes—each verifies the
package SHA-256 digest and detached ECDSA signature before running `apt`/`dpkg`
or Windows Installer and sends the enrollment code only in the HTTPS request
body:

1. **Prepared installer script** (one-use Linux bash or Windows PowerShell).
2. **Temporary LAN portal** (`/install`, time- and CIDR-bounded window).
3. **Remote SSH push** via `ominullctl`:

```bash
ominullctl enrol push --platform linux --sudo --role server ops@linux-host
ominullctl enrol push --platform windows admin@windows-host
```

Before using signed isolation or remote response actions on a tenant, sign its
trust bundle with the release key (`scripts/sign-trust-bundle.sh TENANT`).
Windows agents self-update through verified MSI descriptors; Linux agents do
not self-update from the hub and update out-of-band via
`scripts/update-linux-agents.sh`. See the
[project guide](docs/project-guide.md#install-the-hub) and
[release runbook](docs/RELEASE.md) for hosted routing, certificate renewal, and
key rotation.

## Development and verification

Public verification commands from the repository root:

```bash
scripts/version.sh check
(cd hub && go test -race ./... && go vet ./...)
node --check hub/pkg/server/web/app.js
bash -n scripts/*.sh
scripts/build-packages.sh
OMINULL_RELEASE_VERSION="$(scripts/version.sh show)" scripts/test-package-lifecycle.sh
```

Linux agent builds require `clang`, `bpftool`, `libbpf-dev`, `libelf-dev`, and
`pkg-config` (see [`docs/RELEASE.md#build-requirements`](docs/RELEASE.md#build-requirements)).
Live kernel eBPF and Windows ETW fixtures (`scripts/test-native-telemetry.sh`,
`scripts/test-windows-udp.ps1`) require an isolated lab. Some repository notes
reference `st`, the author's private workspace tool; the commands above are the
public equivalents. See [`TESTING.md`](TESTING.md) and
[`docs/project-guide.md#build-test-and-release`](docs/project-guide.md#build-test-and-release)
for full gate and release detail. Production deployment requires separate
authorization and credentials.

## Documentation

- [Interactive walkthrough (illustrated, synthetic)](https://elias-leslie.github.io/portfolio/#demo): guided portfolio demo of console and containment workflows.
- [Project guide](docs/project-guide.md): hub installation, TLS/identity, agent enrollment, CLI/API, and release workflow.
- [AI-agent egress](docs/AGENT_EGRESS.md): session lineage attribution, policy modes, cgroup blocking, lab demonstration, and limits.
- [Production readiness](docs/PRODUCTION_READINESS.md): lab verification evidence, performance fixtures, and remaining field checks.
- [Trust fabric](docs/TRUST_FABRIC.md) and [response threat model](docs/RESPONSE_THREAT_MODEL_AND_TRUSTED_ORIGIN.md): trust separation, key pinning, clock disagreement, and grant boundaries.
- [Release runbook](docs/RELEASE.md) and [testing guide](TESTING.md): package signing, lifecycle gates, and update flows.
- [Architecture and complexity audit (2026-11-06)](docs/audit-2026-11-06.md): candid signal-to-noise analysis and simplification plan.
- [Host authority](docs/HOST_AUTHORITY.md), [maintenance packages](docs/MAINTENANCE_PACKAGES.md), [remote screen](docs/REMOTE_SCREEN.md), [script supervisor](docs/RESPONSE_SUPERVISOR.md), and [router collection](scripts/router/README.md).
- [Security policy](SECURITY.md) and [License](LICENSE) (Business Source License 1.1, converting to Apache 2.0 two years after release).
