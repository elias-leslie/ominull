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
