# Host authority, lock levels and signed jobs

A **capability ceiling** limits which actions the agent will accept on a host.
A **host authority** is a separate set of Ed25519 public keys pinned by the
host administrator for script jobs. The hub signs ordinary actions in its
own process. The agent enforces local restrictions even when a hub signature
is valid. See the [response threat model](RESPONSE_THREAT_MODEL_AND_TRUSTED_ORIGIN.md).

The shipped agents support signed response for the `default` tenant. The
hub's [remote administration routes are disabled by default](project-guide.md#response-readiness).
The agent still understands host-authority grants, but the former external
signer and delivery route have retired. The current hub cannot supply a
host-authority script grant. A pin therefore blocks ordinary hub script
jobs. It does not, by itself, restrict terminal or screen sessions.

The agent checks these rules in [agent_trust.h](../agent/include/agent_trust.h).
The [dispatcher](../agent/include/response_dispatcher.h) handles job parsing
and replay state.

## Lock levels (capability ceiling)

The ceiling is local to the host. An unreadable ceiling file counts as
`monitor`. An action must be allowed by both the ceiling and the signed
capability manifest. The table describes the maximum permissions for each
level, subject to the other checks above.

| Level | Allowed capabilities |
|---|---|
| `monitor` | Agent updates |
| `isolate` | Isolation, mesh quarantine, evidence collection and updates |
| `signed-scripts` | `isolate` plus host-authority scripts |
| `monitor-signed-scripts` | Evidence collection, updates and host-authority scripts |
| `respond` | All capabilities except scripts |
| `engagement` | All capabilities |

The capability names are `update`, `isolate`, `mesh`, `collect`, `script`,
`terminal` and `screen`. The hub uses a machine's last trust report to flag
blocked requests and scheduled packages. The agent checks every offer
locally. A separate per-machine [remote access setting](REMOTE_SCREEN.md)
can also block terminal and screen sessions at the hub.

## Host authority files

Both live in the agent's key directory: `/etc/ominull/` on Linux, `C:\ProgramData\Ominull\` on Windows. They must be
owned by root and not group- or world-writable (Linux), or owned by SYSTEM or Administrators (Windows); a file that
fails the owner check is not used. The agent reads them at start and **never writes them**; `--repin-trust` leaves
them alone. Restart the agent after changing them.

`host_authority.json`, at most 4 keys:

```json
{"v":1,"keys":[{"id":"<signer_key_id>","role":"tap","ed25519":"<64 hex>"},
               {"id":"<signer_key_id>","role":"auto","ed25519":"<64 hex>"}]}
```

- `ed25519` is the raw 32-byte public key in hex. `id` must equal the lowercase hex SHA-256 of those 32 bytes (the
  `signer_key_id` grants carry); a key whose id is not its fingerprint, a duplicate id, or any malformed entry
  makes the whole file unusable.
- The `tap` role covers scripts and the `auto` role covers only listed
  packages. The legacy role names remain part of the wire format.
- **Fails closed**: once `host_authority.json` exists, scripts take only host-authority grants. If the file is
  unreadable, fails the owner check or is malformed, no key loads and every script is refused.

`host_auto_allow.json`, at most 16 packages:

```json
{"v":1,"packages":[{"name":"zfs-scrub","sha256":"<64 hex>","modes":["audit","enforce"]}]}
```

- `sha256` is the SHA-256 of the package source bytes: the payload's `script_digest`, the same key as
  `hub/pkg/grants/released_packages.json`. `modes`: 1 to 4 lowercase names (`a-z`, `_`, `-`, under 16 bytes).
- Missing or unusable: auto grants run nothing (tap grants are unaffected).

## Endpoint grants: canonical bytes

The signature (Ed25519, 64 bytes, hex in `signature`) is over these bytes. Encoding: `string` = uint32 big-endian
byte length, then the bytes; `hex` = the same as a string after ASCII-lowercasing (the hex text itself, not decoded
bytes); `u32`/`i64` = big-endian two's complement.

| # | V2 (`OMINULL-ENDPOINT-GRANT-V2`) | V3 (`OMINULL-ENDPOINT-GRANT-V3`) |
|---|---|---|
| 1 | string domain tag | string domain tag |
| 2 | u32 version (2) | u32 version (3) |
| 3 | string grant_id | string grant_id |
| 4 | string tenant_id | string tenant_id |
| 5 | string endpoint_id | string endpoint_id |
| 6 | string action_kind | string action_kind |
| 7 | hex action_digest | hex action_digest |
| 8 | string operator_id | string operator_id |
| 9 | string response_session_id | string response_session_id |
| 10 | i64 issued_at (unix s) | i64 issued_at (unix s) |
| 11 | i64 expires_at (unix s) | i64 expires_at (unix s) |
| 12 | hex nonce | hex nonce |
| 13 | hex signer_key_id | **string job_id** |
| 14 | | hex signer_key_id |

V3 is V2 with `job_id` (the hub job the grant is for) after the nonce. JSON form: the V2 fields plus `"job_id"`.
The V3 fixture (`want3`) lives in [the agent's canonical encoding test](../agent/tests/test_response_canonical.c).
See the [agent encoder](../agent/include/response_canonical.h) and
[hub encoder](../hub/pkg/response/dto.go) for the corresponding field order.

Agent checks on a response offer (`Trust_OfferRefusal`, then `Trust_OfferGrantRefusal`):

- the offer's kind equals the grant's, and the manifest and ceiling allow it;
- version 2 or 3; a V3 grant must name the offered job (`job_id` equals the offer's `job_id`);
- endpoint, time window (±60 s around issued/expires) and payload digest, then the signature;
- `script_exec` where a host authority is pinned: V3 only, signed by a pinned host key, `operator_id`
  `nightshift:tap` for a tap key or `nightshift:auto` for an auto key, and for auto the allow-list: the payload's
  `script_digest` is listed and `parameters.mode` is one of its modes. For an auto grant, `"script_digest"`,
  `"parameters"` and `"source"` must each occur exactly once in the payload text;
- everything else verifies against the pinned OmniNull response key.

A refused offer has no acknowledgment or job result. Check `refused` in the
trust report. The hub issues V2 grants. V3 remains in the agent verifier
for grants bound to an individual job.

### Replay cache

An accepted grant's id and nonce are each refused again while its entry is kept: until `expires_at` + 60 s, the
verifier's whole grace. At most 4096 live entries; when full, or when the cache cannot be read, allocated or
written, the new grant is refused, never an old entry dropped. Files: `/var/lib/ominull/replay_cache.state`,
`C:\ProgramData\Ominull\replay_cache.state`.

## Trust report

Each heartbeat's `trust` object adds:

```json
"host_authority":true,
"host_keys":[{"id":"<signer_key_id>","role":"tap"}],
"host_allow":[{"name":"zfs-scrub","sha256":"<64 hex>","modes":["audit"]}],
"host_error":"<why a host file was not used>"
```

`host_keys`, `host_allow` and `host_error` appear only when `host_authority.json` existed when the agent started (it
reads the file only then: write the host files before restarting the agent). `host_authority` is true when at least
one key loaded. The fleet trust view (`GET /api/v1/fleet/trust`, admin) carries the same fields; `host_authority` is
`false`, not absent, for an agent that reported none.
