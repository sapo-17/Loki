#!/usr/bin/env bash
# Install Midra into a local Mythic checkout.
#
# Mythic's `install folder` command expects:
#   <path>/config.json
#   <path>/Payload_Type/<payload-name>/
#
# The repository intentionally keeps the payload under `code/`, so this script
# builds the expected temporary staging layout and then invokes mythic-cli.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'usage: %s /path/to/Mythic\n' "$0" >&2
    exit 2
fi

mythic_dir="$(cd "$1" && pwd)"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cli="$mythic_dir/mythic-cli"

if [[ ! -x "$cli" ]]; then
    printf 'mythic-cli not found or not executable: %s\n' "$cli" >&2
    exit 1
fi
if [[ ! -f "$repo_root/config.json" || ! -d "$repo_root/code" ]]; then
    printf 'repository layout is incomplete: %s\n' "$repo_root" >&2
    exit 1
fi

staging="$(mktemp -d "${TMPDIR:-/tmp}/midra-install.XXXXXX")"
cleanup() {
    rm -rf "$staging"
}
trap cleanup EXIT

mkdir -p "$staging/Payload_Type"
cp "$repo_root/config.json" "$staging/config.json"
cp -a "$repo_root/code" "$staging/Payload_Type/midra"

if [[ ${EUID} -eq 0 ]]; then
    (cd "$mythic_dir" && ./mythic-cli install folder "$staging" -f)
else
    (cd "$mythic_dir" && sudo ./mythic-cli install folder "$staging" -f)
fi