# Ominull production readiness

An operator with a verified release should be able to start on a clean Debian
host, enroll a Linux or Windows machine, investigate its first activity and
tell whether containment took effect. Test the path again after a failure.

## Review and order of work

1. **First run.** The hub and signed agent downloads have separate lifecycles.
   Check what a new hub actually serves. Bring a local or hosted hub from
   package install to a working console and agent URL. Keep identity provider
   setup optional. Check missing artifacts, wrong origins, recovery and upgrades.
2. **Enrollment.** Trace the wizard, installer sheet, LAN portal and unattended
   scripts through the same profile, package signature and redemption checks.
   Support manual install and push to selected, already managed machines.
   Use existing administrator access. Keep credentials out of arguments and
   logs. Report install, first heartbeat and usable observations separately.
3. **Response.** Follow a finding to the machine, evidence, isolation request,
   agent report and release. Distinguish stale, pending, refused and conflicting
   states, including after restart. Check recovery on both supported systems.
4. **Asset and cryptography assessment.** Preserve where and when identity
   and service observations came from. Separate guesses, enrolled devices
   and missing data. Make certificate issues and remediation visible using
   existing evidence. Check offline and partially instrumented machines.
5. **Performance.** Reproduce the cost of collecting, keeping and reading
   telemetry on the same fixture before and after changes. Compare hot
   storage to the existing per-device budget. Keep counts, loss, timing and
   attribution intact. Use measured bottlenecks to choose changes.
6. **Console and release.** Check the workflows with keyboard and narrow
   screens, empty data and failed requests. Remove redundant code and stale
   instructions. Run project, race, package, browser and hygiene checks.
   Distinguish fixture results from installed Linux and Windows evidence.

Keep the existing hub, store, package library, grants and agent transports.
Release the hub before any agent update. Keep unverified field behavior and
any outstanding release requirements visible until proved.

## Implementation and evidence

- The package starts the hub, protects service-owned state and keeps the
  agent updater separate. The wizard resumes after restart and validates
  the actual TLS listeners. Setup needs recent traffic from the same
  authenticated native agent. The signed response keys have a separate check.
- Both manual and SSH installs use the existing signed downloads, profile
  store and transactional redemption. An invitation cannot replace an
  unrelated endpoint. Only an explicit single-use pin can recover an ID
  owned by the same client.
- The Assets page separates enrollment, authenticated identity, certificate proof
  and scan observations. Certificate checks run on demand. Incident actions
  match the endpoint and client. Bulk results, pending requests, stale
  reports, refusals and conflicting reports stay visible.
- On clean Ubuntu 24.04 VMs, APT started the unprivileged hub under systemd.
  The packages used a disposable signing key. Manual installation and
  OpenSSH push across a routed network produced two distinct assets. The
  hub verified both certificates and stored real process traffic from both
  agents. The hub and agent survived reboots. The hub verified the requested
  replacement certificate on the next connection.
- Before the tenant keys were signed, the first run sent a manifest that
  the agent could not verify. The hub now holds it until the agent has the
  policy key or receives the signed bundle with it. A fresh install confirmed
  that the agent accepted the first profile without a spurious refusal.
- The Linux test covered the missing DHCP rule with the proposed baseline
  for that machine. During isolation a separate connection failed and the
  agent kept reporting. Isolation held across a hub reboot. Release restored
  the connection and the agent confirmed it.
- In a disposable Windows 11 VM, an MSI upgrade left the previous executable
  on disk. The corrected upgrade replaced it and preserved the client
  certificate. The installer checks the installed binary before redeeming
  the invitation. The hub verified the agent and received its traffic.
- On Windows another application reached the original hub address during
  confirmed isolation. A later address was restricted to the agent. With the
  fix, the application failed to connect at both addresses. The agent followed
  the address change and reported through a reboot. Release restored access.
  Linux limits that connection by service account, so other processes running
  as the same user can still use it.
- In the routed Linux lab, isolation and release each worked with the agent
  three hours ahead and three minutes behind. A separate application lost
  and regained access both times. The hub reported the offsets and cleared
  the warning after synchronization. Signed fixtures also cover a two-day
  difference, stale replies, replay and an outstanding command at first sync.
  [Clock disagreement](TRUST_FABRIC.md#clock-disagreement) explains the limits.
- The console passed the browser suite. Asset sorting, page selection, the
  install sheet and the SSH command fit a 320-pixel viewport.

## Performance evidence

Use the same workload on both sides of a change. Count physical rows,
observations, bytes and loss separately. These are local fixture measurements.

| Workload | Before | After | Target |
| --- | ---: | ---: | --- |
| Busy listener, one simulated day of hot storage | 49.27 MiB | 1.14 MiB | ≤15 MiB |
| Ingest 92,160 listener samples | 8.33 s | 1.34 s | Keep every sample |
| Uncached conversation query | 524.5 ms | 17.8 ms | Under 250 ms |
| Cold analytics, 400,896 physical rows | 496 ms | 278 ms | Under 500 ms |
| 1,007 assets, mounted rows | — | 100 | ≤100 and under 250 ms |

The busy fixture used four peers and 2,880 uploads. Repeated observations of
a service share a minute row. The first client port represents that group.
Findings keep the original port. No existing observations were rewritten.
The larger fixture reached 7.6 ms for the slowest of 12 uploads. The dense
topology case still returned about 36 MiB before compression for 83,581
edges. Keep the complete graph available and measure the real workload
before introducing a summary view or changing retention.

## Release evidence still needed

- Check the release-signed packages and public agent route in a hosted
  environment with real DNS and identity services. The isolated checks
  used separate hostnames, routed subnets and a test identity provider.
- Verify SSH push to a Windows host running OpenSSH. The Windows VM used
  the native MSI over a lab management channel. The hourly retry after a
  dropped Windows certificate and the full 12-hour offline recovery period
  still need elapsed-time evidence.
- Use the [release runbook](RELEASE.md) for the hub-first rollout. Compare
  real storage growth and query latency before and after a full busy day.
  Treat an offline machine as unobserved until it reports again.
