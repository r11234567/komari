#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 || -z $1 ]]; then
  echo 'usage: bash scripts/ci/e2e/install-browser-tools.sh <install-directory>' >&2
  exit 2
fi
source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/browser-tools" && pwd)"
mkdir -p "$1"
cp "$source_dir/package.json" "$source_dir/package-lock.json" "$1/"
npm --prefix "$1" ci --no-audit --no-fund
