#!/usr/bin/env bash
set -euo pipefail
tag=$1
source_sha=$2
output=${3:-}
gate=third_party/komari-proto/scripts/ci/stable-release.cjs
[[ -f "$gate" ]] || { echo "Pin the published stable Proto gitlink first (see docs/development/release.md)." >&2; exit 1; }
node "$gate" main komari "$source_sha" build.yml codeql.yml
node scripts/release/panel-stable.cjs new-version "$tag"
[[ "$(git rev-parse HEAD)" == "$source_sha" ]]
proto=$(git rev-parse HEAD:third_party/komari-proto)
web=$(git rev-parse HEAD:third_party/komari-web)
[[ "$(git -C third_party/komari-web rev-parse HEAD:third_party/komari-proto)" == "$proto" ]]
proto_tag=$(node "$gate" latest komari-proto "$proto" contracts.tar.gz SHA256SUMS)
web_tag=$(node "$gate" latest komari-web "$web" default-theme.zip dist-release.zip SHA256SUMS release-pins.json)
pins=$(gh release download "$web_tag" -R r11234567/komari-web -p release-pins.json -O -)
jq -e --arg web "$web" --arg tag "$web_tag" --arg proto "$proto" --arg pt "$proto_tag" \
  '.source_sha == $web and .tag == $tag and .dependencies.proto.sha == $proto and .dependencies.proto.tag == $pt' <<< "$pins" >/dev/null
if [[ -n "$output" ]]; then
  jq -n --arg src "$source_sha" --arg tag "$tag" --arg p "$proto" --arg pt "$proto_tag" --arg w "$web" --arg wt "$web_tag" \
    '{source_sha:$src,tag:$tag,dependencies:{proto:{sha:$p,tag:$pt},web:{sha:$w,tag:$wt}}}' > "$output"
fi
