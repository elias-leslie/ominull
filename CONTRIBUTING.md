# Contributing

Keep changes scoped to the retained hub, Linux agent, Windows agent, native
packages, and recovery tooling. Do not add unverified enforcement claims or a
second control channel.

Run the [local gates](TESTING.md#local-gates) for the affected components. Include a regression test for fixes. Format changed Go files with `gofmt`. For console work, update the source and regenerate the tracked bundle with `node web-build/build.cjs` after installing the locked web dependencies. Exercise the changed flow with a keyboard and a narrow viewport.

Package and release changes need [separate checks](docs/RELEASE.md#first-build-from-source). The maintainer rollout changes live systems and is outside the contributor workflow.

Never commit credentials, certificates, package signatures from another key,
private deployment values, databases, or generated binaries. Use the operations
vault and the ignored deployment hook for live credentials.

Preserve unrelated working-tree changes. Inspect staged diffs for scope,
secrets, durable-data deletion, and package payloads before pushing.
