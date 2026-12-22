#!/usr/bin/env bash
# build-hub-input.sh [TARGET...]: builds the agent's hub-input library
# (agent/hubinput), for Linux and Windows unless targets are named, offline from
# its vendored, lock-pinned crates, into build/hubinput/<target>/.
# The Linux agent's container build reads the archive from there through /src.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="${ROOT_DIR}/agent/hubinput"
OUT="${ROOT_DIR}/build/hubinput"

# A fresh CI checkout has no vendor directory: fetch what Cargo.lock pins there.
if [ ! -d "${CRATE}/vendor" ]; then
    vendor=(cargo vendor --locked --manifest-path agent/hubinput/Cargo.toml agent/hubinput/vendor)
    if [ "${CI:-}" != "true" ]; then
        echo "[-] Missing agent/hubinput/vendor. Run this from the repository root:" >&2
        echo "    ${vendor[*]}" >&2
        exit 1
    fi
    # Run outside the crate so its offline source configuration stays in place.
    (cd "${ROOT_DIR}" && "${vendor[@]}" --quiet >/dev/null)
    if command -v rustup >/dev/null; then
        rustup target add x86_64-pc-windows-gnu
    fi
fi

[ "$#" -gt 0 ] || set -- x86_64-unknown-linux-gnu x86_64-pc-windows-gnu
for target in "$@"; do
    (cd "${CRATE}" && \
        RUSTFLAGS="--remap-path-prefix=${ROOT_DIR}=/ominull --remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/cargo" \
        CARGO_TARGET_DIR="${OUT}/target" \
        cargo build --release --locked --offline --target "${target}" --quiet)
    mkdir -p "${OUT}/${target}"
    cp "${OUT}/target/${target}/release/libominull_hubinput.a" "${OUT}/${target}/"
    echo "[+] ${target}: $(wc -c < "${OUT}/${target}/libominull_hubinput.a") bytes"
done
