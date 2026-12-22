# Ominull

**Which process made that connection, and what would break if you stopped it?**

Ominull is a self-hosted console for investigating network activity and containing Linux and Windows endpoints. I built it to put the evidence behind an alert, the scope of the response and the path to recovery in front of the same operator.

[Explore a synthetic fleet](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic) · [Try the Aico walkthrough](https://elias-leslie.github.io/portfolio/#demo) · [Read the engineering guide](docs/engineering-guide.md)

[![Ominull traffic view with a sample connection attributed to the Log cleanup session and a preview of the agent rule](docs/images/ominull-console-demo.png)](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic)

**Try the investigation.** [Filter for AI sessions](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic?mark=agent) and select **Log cleanup**. The detail panel connects `curl` to the session that started it, the destination `paste.example.net` and a rule that would flag the connection. The data is synthetic. The public demo cannot issue commands.

## One machine, two AI sessions

Two coding sessions can run the same tools and reach the same destination. A process name alone may tell you very little about which job initiated the traffic.

On Linux, Ominull uses process ancestry and an [Aico](https://github.com/elias-leslie/aico) window ID to associate a connection with a session. The default policy shows what a rule *would* do. In a [lab experiment](docs/AGENT_EGRESS.md), blocking the destination for one Codex session left a second session and an unrelated process able to reach it.

**Limits.** Session blocking requires a dedicated Linux control group on a lab machine. Attribution helps manage cooperating agents and can be evaded. Windows does not report agent sessions. Flow observations have coverage limits and contain no packet payloads.

## What operators can verify

| Question | How Ominull answers it |
| --- | --- |
| What changed? | The [Go hub](hub/) correlates socket observations with process identity, first-seen destinations and traffic baselines. The [detector](hub/pkg/detector/) separates urgent pages from records and digests. |
| Which hosts are involved? | The console maps devices, processes and conversations. An optional [router collector](scripts/router/README.md) adds DHCP, DNS and connection evidence for devices without agents. |
| Who can act? | A device certificate authenticates an endpoint. The hub signs time-limited response grants separately. Each agent checks grants and its own [local capability limit](docs/HOST_AUTHORITY.md). |
| How does a host recover? | Isolation retains a path to the hub. Agents have an offline release timer. A separate Windows recovery utility can remove Ominull’s filters. [Verification status](docs/PRODUCTION_READINESS.md) |

The hub embeds the operator UI and SQLite store. Native C agents sample TCP socket counters and observe UDP through [eBPF on Linux](agent/linux/bpf/udp.bpf.c) and ETW on Windows. Host isolation uses Linux firewall rules or [Windows Filtering Platform](agent/windows/wfp_user.c).

**What if the hub fails mid-operation?** A failed playbook progress save can leave work queued. Ominull reuses the job for that step on retry. The [engineering guide](docs/engineering-guide.md#what-happens-when-a-request-fails) also covers telemetry retries, the limits of duplicate protection and native agent payload sizes.

## Measured performance

These measurements describe repeatable local workloads. Fleet performance depends on traffic and hardware.

| Storage operation | Before | After |
| --- | ---: | ---: |
| [One simulated day of listener storage](docs/PRODUCTION_READINESS.md#performance-evidence), 92,160 observations | 49.27 MiB | 1.14 MiB |
| [First-seen destination lookup](hub/pkg/storage/destination_history_test.go), 100,000 synthetic profiles | 21 ms | 11 µs |
| [Baseline resolution](hub/pkg/storage/baseline_resolution_performance_test.go), 1,000 unrelated policies | 9 ms | 27 µs |

## Run the demo offline

From the repository root, run the following with Python 3.10 or newer. Open the printed path in a browser. No package installation, account, signing key or network service is needed.

```bash
python3 scripts/export-demo.py
```

The exporter writes `build/demo/index.html` and its local assets. It uses the console’s fixtures, removes the live client and disables writes. Reloading the page resets the demo data.

## Deploying your own hub

Start with [building and signing the packages](docs/RELEASE.md#first-build-from-source), then follow the [hub installation guide](docs/project-guide.md#install-the-hub). GitHub Releases does not distribute signed binaries. An independent deployment needs its own release signer and matching public verification material in the hub and both agents.

**Plan network access before installation.** The packaged HTTP listener defaults to `:9999` on all interfaces. Keep setup on a private network with restricted access. Opening the loopback address alone does not limit who can reach the listener.

The demo illustrates operator workflows. Real response features are [gated separately](docs/project-guide.md#response-readiness) and require a signed trust bundle. Use the default tenant for native response. Review the [remaining release checks](docs/PRODUCTION_READINESS.md#release-evidence-still-needed) before rollout.

## Development and verification

```bash
scripts/version.sh check
cd hub
go test -race ./...
go vet ./...
go test ./pkg/storage -run '^$' -bench 'BenchmarkFirstSeenDestination|BenchmarkBaselineResolution'
```

The [CI workflow](.github/workflows/ci.yml) exercises Go race detection, native Linux and Windows fixtures, comparisons between C and Rust parsers, package identities and the console in Chromium, Firefox and WebKit. The [testing guide](TESTING.md#local-gates) lists the local commands. [Field verification](docs/PRODUCTION_READINESS.md) tracks what has been observed on installed systems.

## Documentation

- [Architecture, performance and limitations](docs/engineering-guide.md) · [November audit and follow-up](docs/audit-2026-11-06.md)
- [Trust fabric](docs/TRUST_FABRIC.md) · [Response threat model](docs/RESPONSE_THREAT_MODEL_AND_TRUSTED_ORIGIN.md)
- [Maintenance packages](docs/MAINTENANCE_PACKAGES.md) · [Remote screen](docs/REMOTE_SCREEN.md) · [Script supervisor](docs/RESPONSE_SUPERVISOR.md)
- [Security policy](SECURITY.md) · [Business Source License 1.1](LICENSE)
