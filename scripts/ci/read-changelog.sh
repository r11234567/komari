#!/usr/bin/env bash
set -euo pipefail
tag=${1:?Usage: read-changelog.sh TAG}
awk -v heading="## $tag" '
  /^## / { active = ($0 == heading); if (active) sections++ }
  active { print; if ($0 != heading && /[^[:space:]]/) content = 1 }
  END { if (sections != 1 || !content) exit 1 }
' CHANGELOG.md || { printf 'Expected one non-empty changelog section: ## %s\n' "$tag" >&2; exit 1; }
