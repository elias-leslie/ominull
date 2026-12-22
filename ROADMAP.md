# Ominull roadmap

Ominull brings Linux and Windows endpoint observations, detection and response into one self-hosted console. The [verification record](docs/PRODUCTION_READINESS.md) separates lab results from work that still needs a live environment.

## Now

- Verify the hosted agent route and Windows OpenSSH installation with release-signed packages before a hub-first rollout. Follow the [release runbook](docs/RELEASE.md).

## Next

- Observe the full 12-hour offline recovery timer. Shorter tests confirmed automatic release after five minutes on both platforms. Confirm the Windows agent's hourly retry after a dropped certificate. Retest the timing of isolation around a hub address change, including the interval before the move. The [routed lab](docs/PRODUCTION_READINESS.md) confirmed the corrected behavior at both addresses. See [trust fabric](docs/TRUST_FABRIC.md).

## Later

- Evaluate AI-assisted review of asset relationships using a small graph in the existing store. See the [design evaluation](docs/BLOODHOUND_EVALUATION.md).
- Back up and validate the lab router configuration before testing network segmentation, parental controls and DNS filtering for unmanaged devices.
- Revisit the C agent implementation only if maintenance costs warrant a measured migration. Assess Linux remote administration parity, a portable Windows-first collector, labeled lab exercises and a time-boxed Velociraptor comparison.
- Evaluate commercial signing, licensing, multi-tenant deployment and macOS support.
- Keep endpoint collection and response lightweight as the fleet grows.
- Finish the [engineering audit](docs/audit-2026-11-06.md) follow-up. Check version and signed profile convergence on returning hosts, software inventory and the upgrade from 1.8.87. Before wider Windows rollout, verify service restart, reboot, filter restoration and uninstall during isolation on the release build. Check recovery timer behavior across service restarts, expired grants for offline hosts, mesh release and response job retention. Exercise the PowerShell bootstrap on a build host with PowerShell installed.
