#!/usr/bin/env bash
# Keep the checked-in release identifiers used by the retained hub and agents aligned.
# Package filenames take VERSION at build time; they are deliberately not duplicated here.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION_FILE="${ROOT_DIR}/VERSION"

canonical() { sed 's/^[[:space:]]*//;s/[[:space:]]*$//' "${VERSION_FILE}"; }
is_version() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

version_sites() {
    cat <<SITES
hub bundled agent|hub/cmd/main.go|defaultAgentVersion =
linux agent|agent/linux/main.c|#define OMINULL_LINUX_AGENT_VERSION
windows agent|agent/include/agent.h|#define OMINULL_AGENT_VERSION
SITES
}

cmd_check() {
    local want status=0
    want="$(canonical)"
    if ! is_version "${want}"; then
        echo "[-] VERSION must be major.minor.patch." >&2
        return 1
    fi
    if [ "$#" -gt 0 ] && [ "$1" != "${want}" ]; then
        echo "[-] Requested release '$1' differs from VERSION (${want}). Run scripts/version.sh bump <version> before packaging a new release." >&2
        return 1
    fi
    while IFS='|' read -r label file prefix; do
        [ -n "${label}" ] || continue
        local got
        got="$(sed -nE "s/^[[:space:]]*${prefix} \"([^\"]*)\".*/\1/p" "${ROOT_DIR}/${file}")"
        if [ "${got}" != "${want}" ]; then
            echo "  [-] ${label} (${file}): ${got:-<not found>} != ${want}"
            status=1
        else
            echo "  [+] ${label} (${file}): ${got}"
        fi
    done < <(version_sites)
    if [ "${status}" -ne 0 ]; then
        echo "[-] Version drift detected. Run: scripts/version.sh bump ${want}" >&2
    else
        echo "[+] All retained release version sites agree on v${want}."
    fi
    return "${status}"
}

cmd_bump() {
    local new="$1" old
    if ! is_version "${new}"; then
        echo "[-] Version must be major.minor.patch (got '${new}')" >&2
        exit 1
    fi
    old="$(canonical)"
    printf '%s\n' "${new}" > "${VERSION_FILE}"

    while IFS='|' read -r _ file prefix; do
        sed -E -i "s/^([[:space:]]*${prefix} )\"[^\"]*\"/\1\"${new}\"/" "${ROOT_DIR}/${file}"
    done < <(version_sites)

    echo "[+] Bumped Ominull ${old} -> ${new}"
    cmd_check
}

case "${1:-show}" in
    show) canonical ;;
    check) shift; cmd_check "$@" ;;
    bump) cmd_bump "${2:?usage: version.sh bump <version>}" ;;
    *) echo "usage: version.sh [show|check [expected-version]|bump <version>]" >&2; exit 1 ;;
esac
