# Release runbook

[Project overview](../README.md) · [Installation](project-guide.md#install-the-hub) · [Verification record](PRODUCTION_READINESS.md)

## First build from source

For a tour without installing an agent, open the [synthetic console](https://elias-leslie.github.io/portfolio/console/?demo=true#/traffic). For code changes, start with the [local tests](../TESTING.md#local-gates). Neither path needs a signing key or a deployment.

Use a clean Linux build checkout for packaging. The build replaces previous package outputs in `dist/`. Use the Go toolchain specified in [go.mod](../hub/go.mod), Cargo with the Linux and Windows GNU targets, Docker with readable kernel BTF, MinGW-w64, binutils, dpkg-dev, wixl and msitools. The lifecycle test also needs Bubblewrap and user namespaces. See the [packaging job](../.github/workflows/ci.yml) for the hosted environment.

1. **Choose the trust root for your own fleet.** The repository ships public verification material only. For an independent deployment, arrange an ECDSA P-256 release signer. Before building, align the public PEM and Windows coordinates in [the agent header](../agent/include/release_key.h) with `ReleasePublicKeyPEM` in [the hub](../hub/pkg/response/trust.go). The [signing backend](../scripts/lib/signing-backend.sh) checks all three against the signer. Keep private material outside the checkout. Existing fleets need a planned key rotation.
2. **Prepare a fresh checkout.** From the repository root, fetch the locked Rust dependencies before the offline compilation steps. The example assumes rustup manages the host toolchain.

   ```bash
   scripts/version.sh check
   rustup target add x86_64-unknown-linux-gnu x86_64-pc-windows-gnu
   cargo vendor --locked --manifest-path agent/hubinput/Cargo.toml agent/hubinput/vendor
   screen/vendor.sh
   scripts/build-packages.sh
   ```

3. **Sign, bundle and verify.** Configure the [signing backend](#signing) outside the checkout. Run `scripts/sign-release.sh` to sign and bundle the endpoint downloads into the hub package, then `scripts/test-package-lifecycle.sh`. Verify package signatures and exercise [fresh installation](#order) on a disposable host before using the [hub installation guide](project-guide.md#install-the-hub). A successful compile alone leaves the agent enrollment path incomplete.

## Maintainer rollout

The following commands target an existing, configured deployment. They change running services. An independent build ends at the verification step above.

A hub change goes live with `scripts/deploy-hub.sh` alone. An agent release is
`scripts/release.sh`:

```bash
OMINULL_SIGNING_BACKEND=command \
OMINULL_SIGNING_COMMAND=~/.local/bin/ominull-release-signer \
BPFTOOL=/usr/sbin/bpftool \
scripts/release.sh --version X.Y.Z [--canary IDS]
```

`release.sh --help` lists its options. It refuses when nothing the agents ship changed
since the last `Release X.Y.Z` commit, and when anything uncommitted would ship, since the
gates and package builds read the working tree. It counts changes from the commit the last
release was built from (`VERSION.source`), since agent work can land while a release builds.
With other work in the checkout, release from a worktree, then commit the version bump and
`VERSION.source` that `release.sh` leaves there:

```bash
git worktree add --detach DIR HEAD
cp -a agent/hubinput/vendor DIR/agent/hubinput/
cp -a screen/helper/vendor DIR/screen/helper/
cp -a screen/viewer/vendor DIR/screen/viewer/
cp -p scripts/st_extension/production.local.json DIR/scripts/st_extension/
ln -s "$PWD/.dev-tools" DIR/.dev-tools   # st browser writes its results to the registered checkout
```

## Order

1. Gates: gofmt, hub tests and vet, script tests, BPF build, collector feedback
   loops, fuzz replay, the Rust hub-input comparison.
2. `scripts/build-packages.sh` builds the agents and hub and the three native
   packages, and checks ownership and writable modes.
3. `scripts/sign-release.sh` signs every package and sidecar with the release key
   and bundles the signed endpoint packages into the hub package. Platform-native
   signatures (below) go on first, so the release key covers the final bytes.
4. The [fresh-install check](../hub/pkg/bootstrap/fresh_install_test.go) verifies
   packages in `dist/` using the Linux bootstrap logic. The Windows check runs
   when PowerShell 7 is available as `pwsh` or through `OMINULL_PWSH`.
   `scripts/test-package-lifecycle.sh` exercises Debian install, upgrade,
   downgrade refusal, removal, reinstall and purge in an isolated root. It
   inspects MSI contents and installer tables on Linux.
5. `scripts/deploy-hub.sh`, then `scripts/publish-agents.sh`.
6. `scripts/update-linux-agents.sh` installs on the Linux machines.
7. The hub rolls the Windows agents, canaries first when named.

Platform-native signing is optional and sits under the release signature, which is
what agents and installers check. Authenticode covers the Windows executables and
the MSI, so Windows and SmartScreen can name the publisher; a debsigs origin
signature covers the Debian packages. Set `OMINULL_AUTHENTICODE_COMMAND` (a token,
HSM or signing service that timestamps for itself) or `OMINULL_AUTHENTICODE_PFX`,
`OMINULL_AUTHENTICODE_PASSFILE` and `OMINULL_AUTHENTICODE_TIMESTAMP_URL`; and
`OMINULL_DEB_GPG_KEY`. `OMINULL_AUTHENTICODE_CAFILE` names the roots a result is
verified against when the system's don't include the CA's. Set them for both
`build-packages.sh` and `sign-release.sh`, which sign the programs and the MSI
separately; `release.sh` runs both. Needs `osslsigncode`, `msitools` and `gpg`.
Unset, the packages are left as built and the build says so. Once set, any signing
or verification failure stops the release, as does a half-made setup or a signed
MSI holding an unsigned program. A signed build no
longer matches an unsigned one byte for byte, and a timestamped one differs each
run, so a reproducibility comparison needs the signing variables unset.
`scripts/lib/native-sign.sh` holds the details.

When `OMINULL_HUB_URL` or `OMINULL_ADMIN_KEY` is unset, `scripts/lib/hub-admin-key.sh`
fills them in: the URL from `hub_base_url` in the ignored
`scripts/st_extension/production.local.json`, the key from the first line of
`/etc/ominull/admin.key` in the hub container, read into the environment only.

## Signing

Every package has a detached ECDSA P-256 signature and a SHA-256 sidecar, made with
the one release key. Its public half is compiled into each agent
(`agent/include/release_key.h`); the private key stays in the operator's key store.

For a standalone build, the default `file` backend reads `OMINULL_SIGNING_KEY`
as the **path** to an approved ECDSA P-256 PEM key outside the repository.
An encrypted PEM can use an interactive prompt or a protected passphrase file
referenced by `OMINULL_SIGNING_PASSFILE`. Keep both files out of the checkout,
build logs and artifacts.

The maintainer rollout uses `OMINULL_SIGNING_BACKEND=command` and sets
`OMINULL_SIGNING_COMMAND` to the signer executable. The bundled
[`ominull-release-signer`](../hub/cmd/ominull-release-signer) uses a privileged
helper to sign the package set frozen at the beginning of a release.

Bootstrap (`/bootstrap.sh`, `/bootstrap.ps1`, the enrolment pages) installs only a
package the embedded release key signed.

## Linux updates

Linux agents do not self-update and the hub refuses them in update requests.

`scripts/update-linux-agents.sh VERSION [--canary IDS] [--only IDS] [--reinstall]`
checks the package signature against the pinned key, then goes machine by machine,
canaries first. On each it runs `scripts/lib/install-agent-deb.sh` as root over
Proxmox (`pct exec`, `qm guest exec`, ssh to the host) or locally with sudo. That
script downloads the package from the hub the agent talks to, checks the digest the
operator verified, runs `dpkg -i`, and waits for the service to stay up; otherwise
the previous binary goes back. The hub must then hear the new version from the
machine, or the previous binary goes back too. The first failure stops the run.
Powered-off machines are listed for a rerun and are never started for this.
Endpoints not named `linux-<machine>` are mapped in `linux_agent_machines` in the
production config.

The package installs `/opt/ominull/bin/ominulld` and `ominull-agent.service`.
Upgrades preserve the enrollment files in `/etc/ominull`. Ordinary removal
keeps them too. A [purge](../packaging/linux/agent/postrm) removes the agent
configuration, enrollment credentials and update files. Local trust state
survives a purge, as described below.

## Windows updates

The agent receives a signed descriptor in an authenticated telemetry response and
uses only the path in it, never another host. It validates the path and digest,
verifies the package and its release statement against the pinned key, stages in an
administrator-only folder and runs `msiexec.exe /i <package> /qn /norestart`.

The MSI owns `C:\Program Files\Ominull\ominulld.exe`, the user-mode WFP recovery
tool, screen helper, `ominulld` service registration and uninstall metadata. A major upgrade
preserves the identity files in `C:\ProgramData\Ominull`. A full removal runs the
recovery tool first. The service has SCM recovery actions set on every start. MSI
owns file replacement and rollback; a failed transaction leaves the prior install
authoritative.

An update job stays pending until the endpoint reports the target version and native
package provenance: package identity, registered version, install type and provenance
status must agree, not the binary version alone. A failed digest, signature,
installer, restart or heartbeat does not clear the job. Update failure must not release
or widen containment.

## Trust state after uninstall

Both a Linux purge and a full [Windows uninstall](../agent/windows/wfp_user.c)
leave the [local trust state](../agent/include/agent_trust.h) in place. This
includes the response authority pin (`trust.pin`), highest accepted epoch
(`trust.epoch`) and any local capability ceiling (`capability.ceiling`).
Reinstalling can therefore preserve an earlier authority or a stricter local
limit. A move to a different authority requires an explicit trust migration.
The agent's `--repin-trust` operation retains the highest accepted epoch.

## Build requirements

Linux needs `clang`, `bpftool`, `libbpf-dev`, `libelf-dev` and `pkg-config`.
`scripts/build-bpf.sh` generates ignored skeletons under `build/bpf` from
`/sys/kernel/btf/vmlinux` or `OMINULL_VMLINUX_BTF`; `BPFTOOL` names the tool. Host builds
serve the tests only. The shipped agent is built by `scripts/build-linux-agent.sh` in a
pinned Ubuntu 24.04 container (`OMINULL_AGENT_BUILD_IMAGE`), because the skeleton must
come from the oldest supported libbpf headers; `scripts/check-agent-libbpf.sh` enforces
that. Live kernel and ETW fixtures (`scripts/test-native-telemetry.sh`,
`scripts/test-windows-udp.ps1`) need an isolated lab.
