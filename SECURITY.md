# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities using
[GitHub's private vulnerability reporting](https://github.com/elias-leslie/ominull/security/advisories/new).

Include these details in a private report.

- affected component (hub, Linux or Windows agent, Rust input library in
  `agent/hubinput`, screen components in `screen/`, packaging or router collector)
  and version
- reproduction steps or proof of concept
- expected impact
- any known workaround or mitigation

Do not open a public GitHub issue for a suspected security problem, and do not
attach live credentials or private endpoint data.

## Supported versions

| Version | Supported |
|---------|-----------|
| latest `main` | Yes |
| older commits and snapshots | No |

Reports are handled on a best-effort basis. No formal SLA is offered.

## Security model

Ominull treats telemetry, containment state, enrollment credentials, and signed
updates as security-sensitive.

### Trust boundaries

- The Debian hub package starts plain HTTP at `:9999` on all interfaces.
  Restrict access before installation and use HTTPS for remote management.
  See the [private lab setup](docs/project-guide.md#install-the-hub).
- The hub authenticates operators with protected admin/session identities and
  agents with unique per-device credentials. It can additionally require
  endpoint client certificates issued by its local CA.
- The endpoint certificate identity must match the reported endpoint. Retired
  endpoints cannot be revived by a late heartbeat.
- Enrollment codes are scoped and bounded. Bootstrap validates package digest
  and detached ECDSA signature, then invokes the registered native package
  manager without placing enrollment material in a URL or service argument.
- The release public key is compiled into agents. The private signing key is
  kept outside the repository, the hub, and CI.
- The hub persists desired isolation state. Agents check signed instructions
  and report what they applied. The shipped agents support signed response
  only for `default`. Check the [response prerequisites and feature
  settings](docs/project-guide.md#response-readiness) before relying on it.

### Credentials

Keep admin keys, tenant keys, device credentials, certificates and
deployment values outside the repository. Use protected credential files.
Command-line credentials are visible in local process metadata. Do not
put secrets in logs, fixtures, issue text, package metadata, or shell history.

Machine routes reject shared tenant keys for agent authentication. Each
endpoint needs a unique device credential. The migration period has ended.

### Enforcement truth

Linux uses socket inspection for TCP, an embedded eBPF CO-RE program for UDP
observations, and iptables/ip6tables for host isolation. Windows uses kernel
network ETW events for UDP and user-mode management of Windows Filtering
Platform rules for isolation. Flow telemetry is not packet-content inspection. Byte fields are
reported only when measured by the collector, and analytics label partial
coverage.
