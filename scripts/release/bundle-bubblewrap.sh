#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

# Alpine 3.24's non-setuid, static build. Keep the source notice in sync.
version=0.12.0-r0
case "${1:-}" in
  amd64)
    arch=x86_64
    machine='Advanced Micro Devices X86-64'
    sha=7f5b275f379249b32862a4093a3717c37d8cb2d6d46e6265a125a4b2d2db402c
    ;;
  arm64)
    arch=aarch64
    machine=AArch64
    sha=4c0382f9c08a133c260c189f9daee21a08f7069d09ea5aeb4da8ca122322da64
    ;;
  386)
    arch=x86
    machine='Intel 80386'
    sha=3b28cf829398b46de2cf6a96b12d637ea3566feafbc17c8cf74bf843d599e6d1
    ;;
  riscv64)
    arch=riscv64
    machine=RISC-V
    sha=92673b31c0969cf77bea6256cebb264897d4096964e2bbffc1af6f492edf9e3e
    ;;
  loong64)
    arch=loongarch64
    machine=LoongArch
    sha=7a8e550030228374a302026a7945a983b314c65b08849ac88d3aaf908e258e54
    ;;
  *)
    echo "Unsupported Bubblewrap GOARCH: ${1:-}" >&2
    exit 1
    ;;
esac

work="$(mktemp -d internal/plugin/.bubblewrap.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
curl --fail --silent --show-error --location --retry 3 --proto '=https' \
  "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch/bubblewrap-static-$version.apk" -o "$work/package.apk"
printf '%s  %s\n' "$sha" "$work/package.apk" | sha256sum --check
tar --warning=no-unknown-keyword -xOzf "$work/package.apk" usr/bin/bwrap.static > "$work/bwrap"
export LC_ALL=C
headers="$(readelf -hldW "$work/bwrap")"
if grep -Eq '^[[:space:]]+INTERP[[:space:]]|\(NEEDED\)' <<<"$headers"; then
  echo "Packaged Bubblewrap must be statically linked" >&2
  exit 1
fi
if ! grep -Eq "^[[:space:]]+Machine:[[:space:]]+${machine}$" <<<"$headers"; then
  echo "Packaged Bubblewrap does not match $arch" >&2
  exit 1
fi
mv "$work/bwrap" internal/plugin/bubblewrap.bin
