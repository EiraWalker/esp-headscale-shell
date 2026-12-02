#!/usr/bin/env bash
# Install the exact ESP-IDF-compatible MicroLink shipped by esphome-tailscale.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
if command -v cygpath >/dev/null 2>&1; then root=$(cygpath -m "$root"); fi
url=https://github.com/Csontikka/esphome-tailscale.git
revision=b2521f0eb2082c89e139c2b017247a9820165974
dest="$root/vendor/esphome-tailscale"
mkdir -p "$root/vendor"
if [[ ! -e "$dest" ]]; then
    temp=$(mktemp -d "$root/vendor/.checkout.XXXXXX")
    if command -v cygpath >/dev/null 2>&1; then temp=$(cygpath -m "$temp"); fi
    trap 'rm -rf -- "$temp"' EXIT
    git -C "$temp" init --quiet
    git -C "$temp" config core.autocrlf false
    git -C "$temp" config core.filemode false
    git -C "$temp" config core.untrackedCache false
    git -C "$temp" remote add origin "$url"
    git -C "$temp" fetch --no-tags --depth 1 origin "$revision"
    git -C "$temp" -c advice.detachedHead=false checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$temp" rev-parse HEAD)" = "$revision"
    mv -- "$temp" "$dest"
    trap - EXIT
fi
test -e "$dest/.git"
test "$(git -C "$dest" remote get-url origin)" = "$url"
test "$(git -C "$dest" rev-parse HEAD)" = "$revision"
test -z "$(git -C "$dest" -c core.autocrlf=false -c core.filemode=false -c core.untrackedCache=false status --porcelain --untracked-files=all)"
printf 'Installed esphome-tailscale MicroLink input: %s\n' "$revision"
