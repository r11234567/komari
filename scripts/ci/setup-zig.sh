#!/usr/bin/env bash
# Stdout is the verified compiler directory for GITHUB_PATH or a local PATH.
set -euo pipefail
cache="${1:?usage: bash scripts/ci/setup-zig.sh cache-directory}"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || {
  echo 'This Zig archive is for Linux x86_64.' >&2
  exit 2
}
version=0.14.1
sha=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c
name="zig-x86_64-linux-$version"
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
archive="$cache/$name.tar.xz"
verified() { printf '%s  %s\n' "$sha" "$1" | sha256sum -c >&2; }
if [[ ! -f "$archive" ]] || ! verified "$archive"; then
  tmp=$(mktemp "$cache/.zig-download.XXXXXXXX")
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL "https://ziglang.org/download/$version/$name.tar.xz" -o "$tmp"
  verified "$tmp"
  mv -f "$tmp" "$archive"
fi
# Never use an extracted compiler from a previous cache or build.
destination=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/komari-zig.XXXXXXXX")
tar -xJf "$archive" -C "$destination"
printf '%s\n' "$destination/$name"
