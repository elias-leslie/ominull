# Response threat model, trusted origins and platform requirements

[Project guide](project-guide.md) · [Trust fabric](TRUST_FABRIC.md) · [Host authority](HOST_AUTHORITY.md)

Architecture reference SEC-OMINULL-P0-3. This document describes the controls
in the current source and packages. See [verification records](PRODUCTION_READINESS.md)
for the scope of testing.

## 1. What an operator can rely on

The hub stores telemetry, authenticates operators and signs actions. An
agent with system privileges checks the signed actions it receives. The hub
process has access to its own signing keys, so a compromised hub can issue
signed requests. The release signing key stays outside the hub. Local
restrictions on the endpoint limit which requests the agent can accept.

Three constraints matter when evaluating the system.

- **Network exposure.** A new Debian hub installation starts plain HTTP on
  `:9999` on all interfaces. Use an isolated private lab or restrict inbound
  access before installation. The loopback setup URL does not restrict the
  listener. Use a trusted HTTPS origin for remote management.
- **Response readiness.** The shipped Linux and Windows agents accept a
  release-signed trust bundle only for the `default` tenant. Setup can
  verify telemetry while the response keys still have a warning. Check the
  bundle's release signature and the agent's current trust report separately.
- **Feature availability.** Isolation and release have their own routes.
  Response jobs, evidence, terminal and screen sessions, scripts, maintenance,
  posture and vulnerability routes are unreleased and disabled by default.
  The [response gate](../hub/pkg/server/server.go) returns HTTP 404 for
  authenticated requests when disabled. See [response readiness](project-guide.md#response-readiness)
  for the hub setting and prerequisites.

## 2. Trust boundaries

### 2.1 Agent transport and identity

The packaged agent listener uses HTTPS on port 9443. The agent validates the
server certificate against the configured trust chain. Enrollment issues a
unique device credential and endpoint certificate. A shared tenant key
cannot authenticate an agent.

A direct client certificate is optional by default. If presented, its
identity must match the endpoint. The hub can require client certificates.
Neither the transport nor the device credential authorizes a response job.
See [device authentication](../hub/pkg/server/device_auth.go).

### 2.2 Console origin

The packaged console uses a separate HTTPS listener on port 8443. It sends
HSTS and does not request agent certificates. Operator access depends on
the authenticated identity, role and scope. Signing in does not issue the
browser an endpoint signing key. See [certificate options](#4-console-certificates).

### 2.3 Response and release keys

The hub's [signing package](../hub/pkg/grants) runs in the hub process.
The Debian package uses `/var/lib/ominull/grants` by default. The hub keeps
three Ed25519 key roles for each tenant.

| Key | Purpose |
|---|---|
| Response | Operator-authorized actions |
| Automatic isolation | Detector-initiated isolation only |
| Policy | Capability manifests and signed time proofs for connected agents |

The release signer signs the trust bundle containing the tenant, epoch
and three public keys. The hub accepts a signature over its current
statement. Enrollment alone does not establish a pin.

Both agents verify the bundle's ECDSA P-256 signature in process through
[the Rust input library](../agent/hubinput/src/crypto.rs), using the release
public key compiled into the agent. The [Linux](../agent/include/release_verify_posix.h)
and [Windows](../agent/include/release_verify_win.h) adapters call this
library. The release key also verifies signed package artifacts.

The [agent trust code](../agent/include/agent_trust.h) checks the tenant
and epoch before pinning the bundle in `trust.pin`. It retains an epoch
floor in `trust.epoch` and rejects an older bundle. A new signature on the
hub does not automatically replace an existing pin. A mismatch needs review
by the host administrator. See [trust state after uninstall](RELEASE.md#trust-state-after-uninstall).

### 2.4 Action authorization and delivery

For routes using [signed authorization](../hub/pkg/server/action_authorize.go),
the hub checks the caller's access, resolves the targets and validates the
action payload before signing. It signs on the authorized request. There
is no separate human confirmation step. An operator should check targets
and scope before submitting an action.

- **Binding.** Each grant names a tenant, endpoint, action kind, payload
  digest and validity window. For isolation, the signed payload includes
  the applicable baseline exceptions. The detector's isolation key cannot
  authorize release or mesh quarantine.
- **Local limits.** Agents check the applicable pinned key, target, payload
  and validity window. A signed capability manifest and a local
  [capability ceiling](HOST_AUTHORITY.md#lock-levels-capability-ceiling)
  limit response offers. A pinned host authority further restricts scripts.
- **Delivery.** The hub stages enforcement grants before the handler runs
  and releases them for delivery after success. After an interruption,
  [reconciliation](../hub/pkg/server/agent_trust.go) checks outstanding
  grants against current state. Staged update rollouts can deliberately
  hold grants for later delivery.
- **Evidence.** `ACTION_AUTHORIZED` records authorization. A refusal or
  delivery problem can produce `ACTION_REFUSED`, `ACTION_UNDELIVERABLE`
  or `ACTION_UNDELIVERED`. For containment, verify the agent's fresh
  applied-state report. For a response job, check the job result.

### 2.5 Grant lifetime and replay state

Grant lifetime limits when an agent can accept an instruction. It does
not determine how long an applied isolation lasts. The hub uses different
windows for different actions.

| Grant | Validity |
|---|---|
| Ordinary response job | 5 minutes by default. Requested lifetimes above 1 hour fall back to 5 minutes. |
| Detector isolation | 10 minutes |
| Operator isolation, release or mesh quarantine | 24 hours |
| Agent update | 7 days |
| Playbook step | The signed playbook window, up to 24 hours |

See [grant timing](../hub/pkg/grants/trust.go) and
[playbook windows](../hub/pkg/grants/package_run.go). The detector also
limits automatic isolation to six per tenant per hour and one per endpoint
per ten minutes.

The [response dispatcher](../agent/include/response_dispatcher.h) stores
accepted job grant IDs and nonces in a local state file. Linux uses
`/var/lib/ominull/replay_cache.state` and Windows uses
`C:\ProgramData\Ominull\replay_cache.state`. Entries cover expiry plus
the 60-second grace period. The cache holds up to 4,096 live entries.
When it is full or cannot be read or written, the dispatcher refuses the
new grant. See [replay cache](HOST_AUTHORITY.md#replay-cache).

Isolation and mesh instructions use separate persisted issuance
watermarks to keep older decisions from replacing newer ones. For clock
differences, see [signed time proofs](TRUST_FABRIC.md#clock-disagreement).

## 3. Threats and residual risk

| Scenario | Controls and limits |
|---|---|
| Intercepted traffic | HTTPS authenticates the server and protects traffic. The separate plain HTTP listener needs network restrictions. |
| Stolen operator credential or session | Role and scope limit requests. An administrator credential can authorize sensitive actions without another confirmation. |
| Operator error | Target and payload binding constrain each action. The operator still needs to verify the intended endpoint and review the result. |
| Compromised hub process | The service can access its own signing keys, database and audit records. Endpoint ceilings, host authority and independent release signatures remain important. Hub audit history alone cannot prove integrity after compromise. |
| Compromised host or hypervisor | Local administrators and the underlying operating system are trusted. A service process cannot guarantee protection from a compromised host. |
| Changed or compromised signing key | The agent checks the pinned identity, signature and epoch. Existing pins require explicit review during recovery. Grant expiry alone does not establish trust in a replacement key. |
| Replayed or misdirected job | Tenant, endpoint, action and payload checks bind the job to its target. The agent tracks accepted job grants locally. |
| Compromised endpoint | A device credential identifies its endpoint. It cannot establish that the endpoint's observations are truthful. Corroborate findings with independent evidence. |
| Tampered update | The Windows agent checks the signed update authorization, expected artifact name, version, release statement, package digest and signature. Linux deployment verifies release artifacts through the [Linux update workflow](RELEASE.md#linux-updates). |

## 4. Console certificates

The hub can serve the console directly over HTTPS. The package supports
two certificate sources.

| Source | Operator responsibility |
|---|---|
| Operator-provided PEM certificate and key | Arrange issuance and renewal externally. The hub reads `OMINULL_CONSOLE_TLS_CERT` and `OMINULL_CONSOLE_TLS_KEY`. |
| Certificate issued by the hub CA | Use the configured console hostname and verify the public CA certificate before trusting it on operator machines. |

There is no built-in ACME DNS-01 client. DNS, public certificate issuance
and any tunnel or hosted identity provider are operator-managed. See the
[console CA export instructions](project-guide.md#network-tls-and-identity)
for the packaged certificate path.

## 5. Agent platform requirements

### Linux

The shipped Linux agent is an `amd64` Debian package for a systemd host.
The [build check](../scripts/check-agent-glibc.sh) targets glibc 2.36
(Debian 12) by default. The package records the newest glibc symbol version
the actual binary needs as its `libc6` pre-dependency.
[Package dependencies](../packaging/linux/agent/control.in) include
`libcurl4` or `libcurl3`, `libbpf1`, `openssl` and `iptables`.

TCP observation uses socket and process information. UDP observation
requires readable kernel BTF and permission to attach the embedded eBPF
program. The collector reports unavailable when it cannot attach. Isolation
uses `iptables` and `ip6tables`. The optional terminal backend uses
[`forkpty`](../agent/include/terminal_linux.h).

### Windows

The shipped agent targets x86-64. It uses the IP Helper API for TCP,
kernel network ETW for UDP and user-mode Windows Filtering Platform rules
for isolation. The optional [terminal backend](../agent/include/terminal_windows.h)
requires ConPTY. The [Windows build](../scripts/build-packages.sh)
targets the Windows 10 1809 API level. A build target alone does not
establish tested support for every client or server edition.

## 6. Verification

Use [local checks](../TESTING.md) to review the automated coverage.
For an authorized lab evaluation, record the package version, listener
scope, diagnostic results, latest agent trust report and observed outcome
separately. Distinguish a successful enrollment, an authorized action
and a confirmed endpoint result.
