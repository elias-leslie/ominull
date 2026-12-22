# Ominull

**Which process made that connection, and what would break if you stopped it?**

Ominull is a self-hosted console for investigating network activity and containing Linux and Windows endpoints. I built it to put the evidence behind an alert, the scope of the response and the path to recovery in front of the same operator.

[Explore a synthetic fleet](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic) · [Try the Aico walkthrough](https://elias-leslie.github.io/portfolio/#demo) · [Read the engineering guide](docs/engineering-guide.md)

[![Ominull asset inventory in demo mode, with synthetic hosts grouped by site](docs/images/ominull-console-demo.png)](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic)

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

## Measured performance

These measurements describe repeatable local workloads. Fleet performance depends on traffic and hardware.

| Storage operation | Before | After |
| --- | ---: | ---: |
| [First-seen destination lookup](hub/pkg/storage/destination_history_test.go), 100,000 synthetic profiles | 21 ms | 11 µs |
| [Baseline resolution](hub/pkg/storage/baseline_resolution_performance_test.go), 1,000 unrelated policies | 9 ms | 27 µs |

## Getting started

For a first look, [open the read-only console](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic). It runs in the browser with invented data.

For a real fleet, build the Debian-family hub and Linux agent packages and the Windows MSI using the [release runbook](docs/RELEASE.md). Signed binaries are not distributed through GitHub Releases. Set up your own release key pair and pin its public key in the agent before building.

After verifying the signed package, replace RELEASE_VERSION below with your version.

```bash
sudo apt install ./ominull-hub_RELEASE_VERSION_amd64.deb
sudo ominullctl setup-token
```

Open `http://127.0.0.1:9999/setup` on the hub or through a private port forward. Follow the [installation guide](docs/project-guide.md#install-the-hub) for enrollment, trust bundles, agent verification and response prerequisites.

## Development and verification

```bash
scripts/version.sh check
cd hub
go test -race ./...
go vet ./...
go test ./pkg/storage -run '^$' -bench 'BenchmarkFirstSeenDestination|BenchmarkBaselineResolution'
```

See [testing](TESTING.md) for browser, agent and package coverage. Some development records refer to the author’s private `st` CLI. The [project guide](docs/project-guide.md#build-test-and-release) lists the underlying commands.

## Documentation

- [Architecture, performance and limitations](docs/engineering-guide.md) · [Engineering audit](docs/audit-2026-11-06.md)
- [Trust fabric](docs/TRUST_FABRIC.md) · [Response threat model](docs/RESPONSE_THREAT_MODEL_AND_TRUSTED_ORIGIN.md)
- [Maintenance packages](docs/MAINTENANCE_PACKAGES.md) · [Remote screen](docs/REMOTE_SCREEN.md) · [Script supervisor](docs/RESPONSE_SUPERVISOR.md)
- [Security policy](SECURITY.md) · [Business Source License 1.1](LICENSE)
