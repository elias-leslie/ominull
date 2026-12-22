#!/usr/bin/env bash
# Report the size and digest of previously built packages. This is read-only.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
version="$(scripts/version.sh show)"
packages=(
    "dist/ominull-agent_${version}_amd64.deb"
    "dist/ominull-hub_${version}_amd64.deb"
    "dist/ominull-agent-windows-${version}.msi"
)

for package in "${packages[@]}"; do
    if [[ ! -f "${package}" ]]; then
        echo "Missing ${package}. Prepare the packages first using docs/RELEASE.md (First build from source)." >&2
        exit 1
    fi
done

printf 'Package sizes and SHA-256 digests for Ominull %s\n' "${version}"
stat --format='%n %s bytes' "${packages[@]}"
sha256sum "${packages[@]}"
