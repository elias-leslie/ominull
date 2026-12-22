# Testing

## Local gates

Run these commands from the repository root on Linux. Use the Go version in [hub/go.mod](hub/go.mod), a C compiler for the race detector, libcurl development headers, Python 3 and Node.js with npm. The tests below use fixtures. They do not require an enrolled endpoint or a release key.

```bash
scripts/version.sh check
python3 scripts/test-release-version.py
(cd hub && go test -race ./... && go vet ./...)
```

To exercise the offline export first, run `python3 scripts/export-demo.py` and open the printed file. Select **Log cleanup** in Traffic, inspect its rule in the detail panel and switch to Response to see the read-only summary. The Chromium job repeats this check with the browser offline and the URL flag `demo=false`.

The race suite can exceed Go’s default ten-minute package timeout on a shared runner. [CI](.github/workflows/ci.yml) uses `go test -v -race -timeout=0 ./...` inside its job deadline. Run the console checks separately with Playwright and the browser dependencies installed.

```bash
npm --prefix web-build ci --ignore-scripts
web-build/node_modules/.bin/playwright install chromium
OMINULL_TEST_BROWSER=chromium bash scripts/check-topology.sh
```

The same checks run with Firefox and WebKit in CI. See [package preparation](docs/RELEASE.md#first-build-from-source) for the separate release toolchain. Package verification and live rollout require their own evidence.

The [native CI jobs](.github/workflows/ci.yml) exercise Linux collection and
cross-compile Windows fixtures with warnings enabled. A Windows runner executes
the serialization, adapter and transaction fixtures. The package job checks
Debian metadata and the MSI's version, agent, recovery tool and screen helper.

## Retained capability checks

Exercise authenticated Linux and Windows telemetry, endpoint heartbeat status,
scanner and asset provenance, threat-intelligence matching, behavioral alerts,
baseline readiness, IPv4 and IPv6 isolation, mesh quarantine, dead-man release,
standalone Windows recovery, mTLS identity, signed update rollback, and native
package uninstall. Check that accepted telemetry and control responses are
durable and that errors fail closed.

## Package checks

After [building the packages](docs/RELEASE.md#first-build-from-source), run
`scripts/test-package-lifecycle.sh`. It verifies Debian ownership,
registration, upgrade, downgrade refusal, identity preservation, purge, and
hub-data/PKI preservation in an isolated root. It extracts the MSI and checks
service metadata, uninstall actions, the recovery tool and the screen helper.
Windows installation and removal still need a disposable Windows machine.

Run `scripts/measure-baseline.sh` after packaging to print byte counts and SHA-256
digests for the three files in `dist/` matching `VERSION`. This read-only report
does not build, sign or verify packages.
## Reproduce performance measurements

These benchmarks run on disposable data with the current Go toolchain. Record the commit, CPU, Go version, elapsed time and allocation counts alongside results. Compare the same workload and toolchain on both revisions. The [storage benchmark notes](docs/engineering-guide.md#measured-performance-benchmarks) describe the inputs.

```bash
(
  cd hub
  go version
  go test -run '^$' -bench 'BenchmarkHeartbeatIngestion|BenchmarkSQLiteEventBatchInsert|BenchmarkResponseGateFailClosed' -benchmem ./pkg/server
  go test -run '^$' -bench 'BenchmarkFirstSeenDestination|BenchmarkBaselineResolution|BenchmarkServedTelemetryDay' -benchmem ./pkg/storage
)
```

To time the complete package lifecycle separately, run `time scripts/test-package-lifecycle.sh` with the three matching packages available.

## Runtime checks

Run the real hub route through its middleware. Removed paths must return 404;
tenant keys must fail on admin routes; operator routes must reject malformed
input. Use a managed headless browser or direct HTTP client for console checks.
Record status, package provenance, process count, CPU, RSS, database latency,
and errors during the production observation window.

## Production release

Use `scripts/release.sh`. It installs the signed hub package first, then rolls a
retained canary and the remaining retained endpoints. Never hand-copy an agent
binary or bypass a failed signature, lifecycle, rollback, or convergence gate.

## Historical Phase 0 measurements

The following figures were recorded on September 3, 2026 with an earlier
toolchain and benchmark script. The binary sizes and digests apply only to
that build. Use [hub/go.mod](hub/go.mod) for the current Go version. The
microbenchmarks below do not establish throughput for a live fleet.

### Environment & Toolchain
- **OS:** Linux 6.8.0-138-generic x86_64 (Ubuntu 24.04.4 LTS)
- **CPU:** AMD Ryzen 7 7800X3D 8-Core Processor (16 threads)
- **Memory:** 30,685 MB RAM
- **Toolchains:** Go 1.22.2, GCC 13.3.0, MinGW-w64 GCC 13-win32

### Binary Footprints
| Component | Binary | Size | SHA-256 Digest |
|---|---|---|---|
| Linux Agent | `build/ominulld` | 70,760 bytes | `42e92e5b50fbc0e17c00ee64dc825bad1932a722b0adc56d5e51bf75445689f0` |
| Linux Hub | `build/ominull-hub` | 24,258,990 bytes | `07dd1e59bbe66545ea66edb5744b12d055575719c04da55ec70fae371535b71f` |
| Windows Agent | `build/ominulld.exe` | 404,980 bytes | `d1b3d4baf73c6bd82caa63d68c636586cc35bc584b916ecc86cd186d29d574d8` |
| Windows Recovery | `build/ominull_wfp_user.exe` | 270,930 bytes | `cb229d9fd19dcfbcc2740cf9141743337d3fb6af9f58382de312365d541e1d68` |

### Package Lifecycle Verification
- **Sandbox Test:** `scripts/test-package-lifecycle.sh`
- **Elapsed Duration:** 5,069 ms
- **Scope:** Rootless Bubblewrap namespace verifying Debian agent/hub install, upgrade, downgrade refusal, identity preservation, purge, and Windows MSI table inspection.

### Representative Hub & SQLite Latency
| Workload / Benchmark | Operations / Sample | Latency (ns/op) | Latency (ms) | Memory Allocations |
|---|---|---|---|---|
| `BenchmarkHeartbeatIngestion` | 804 iterations | 1,490,184 ns/op | 1.49 ms | 199,777 B/op (2,458 allocs/op) |
| `BenchmarkSQLiteEventBatchInsert` (50 events/batch) | 157 iterations | 7,692,578 ns/op | 7.69 ms | 68,642 B/op (1,462 allocs/op) |
| `BenchmarkResponseGateFailClosed` (404 reject) | 4,165 iterations | 287,708 ns/op | 0.28 ms | 132,807 B/op (1,724 allocs/op) |
