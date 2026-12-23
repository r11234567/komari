#!/usr/bin/env bash
# Run only on a disposable systemd runner. All services and data are test fixtures.
set -euo pipefail
if [[ $# != 2 && $# != 4 ]]; then
  echo 'Usage: verify-upgrade.sh PREVIOUS CANDIDATE [PREVIOUS_IMAGE CANDIDATE_IMAGE]' >&2
  exit 1
fi
previous=$(realpath "$1")
candidate=$(realpath "$2")
previous_image=${3:-}
candidate_image=${4:-}
root=$(mktemp -d /tmp/komari-release-XXXXXXXX)
chmod 0755 "$root"
id=$(basename "$root" | tr '[:upper:]' '[:lower:]')
success="$id-success.service"
rollback="$id-rollback.service"
helper="$id-helper"
container="$id-docker"
volume="$id-data"
install_token="release-qualification-install-token"

cleanup() {
  if [[ $1 != 0 ]]; then
    sudo journalctl --no-pager -n 100 -u "$success" -u "$rollback" -u "$helper*" || true
    if [[ -n "$candidate_image" ]]; then docker logs "$container" || true; fi
  fi
  sudo systemctl stop "$success" "$rollback" "$helper-success.service" "$helper-rollback.service" >/dev/null 2>&1 || true
  sudo rm -f "/run/systemd/system/$success" "/run/systemd/system/$rollback"
  sudo systemctl daemon-reload || true
  if [[ -n "$candidate_image" ]]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
  fi
  sudo rm -rf -- "$root"
}
trap 'cleanup $?' EXIT

previous_id=$("$previous" version --json)
candidate_id=$("$candidate" version --json)
old_version=$(jq -er .version <<< "$previous_id")
old_hash=$(jq -er .hash <<< "$previous_id")
new_version=$(jq -er .version <<< "$candidate_id")
new_hash=$(jq -er .hash <<< "$candidate_id")
[[ "$old_version" != "$new_version" ]]

wait_version() {
  local url=$1 version=$2 hash=$3
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 3 "$url/api/version" 2>/dev/null |
      jq -e --arg version "$version" --arg hash "$hash" '(.data // .result // .) | .version == $version and .hash == $hash' >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "Version check failed: $url expected $version ($hash)" >&2
  return 1
}

initialize() {
  local url=$1
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 3 "$url/api/install/status" 2>/dev/null |
      jq -e '.data.required == true' >/dev/null; then
      curl -fsS --max-time 25 -H 'Content-Type: application/json' -H "Origin: $url" -H "X-Install-Token: $install_token" \
        --data '{"username":"integration","password":"Integration-test1","sitename":"Release Qualification","description":"","metric_dsn":"./data/metrics.db"}' \
        "$url/api/install/complete" >/dev/null
      return
    fi
    sleep 1
  done
  echo "Installation did not become available at $url" >&2
  return 1
}

login_and_check() {
  local url=$1 cookie
  curl -fsS --max-time 10 -D "$root/headers" -H 'Content-Type: application/json' -H "Origin: $url" \
    --data '{"username":"integration","password":"Integration-test1"}' "$url/api/login" >/dev/null
  cookie=$(sed -nE 's/^[Ss]et-[Cc]ookie: *(__Host-komari_session=[^;]+);.*/\1/p' "$root/headers")
  [[ -n "$cookie" ]]
  curl -fsS --max-time 10 -H "Cookie: $cookie" -H 'Content-Type: application/json' -H "Origin: $url" \
    -H 'Connect-Protocol-Version: 1' --data '{}' "$url/komari.browser.v1.BrowserService/GetSession" |
    jq -e '.loggedIn == true and .username == "integration"' >/dev/null
}

check_installed() {
  curl -fsS --max-time 10 "$1/api/install/status" | jq -e '.data.state == "completed"' >/dev/null
  login_and_check "$1"
}

run_native_case() {
  local name=$1 service=$2 port=$3 target_hash=$4 result=$5
  local dir="$root/$name" url="http://127.0.0.1:$port"
  mkdir -p "$dir/data" "$dir/update/jobs/test"
  install -m 0755 "$previous" "$dir/komari"
  install -m 0755 "$candidate" "$dir/update/jobs/test/candidate"
  sudo tee "/run/systemd/system/$service" >/dev/null <<UNIT
[Service]
Type=simple
WorkingDirectory=$dir
ExecStart=$dir/komari server -l 127.0.0.1:$port
Restart=on-failure
Environment=KOMARI_DEPLOYMENT=linux
Environment=KOMARI_SERVICE_NAME=$service
Environment=KOMARI_INSTALL_TOKEN=$install_token
UNIT
  sudo systemctl daemon-reload
  sudo systemctl start "$service"
  initialize "$url"
  wait_version "$url" "$old_version" "$old_hash"
  check_installed "$url"
  sudo tee "$dir/data/release-qualification.txt" >/dev/null <<< "$name"
  jq -n --arg dir "$dir" --arg service "$service" --arg url "$url" \
    --arg job "$id-$name" --arg target "$new_version" --arg targetHash "$target_hash" \
    --arg old "$old_version" --arg oldHash "$old_hash" '{
      job_id:$job, current_executable:($dir+"/komari"), candidate_executable:($dir+"/update/jobs/test/candidate"),
      data_dir:($dir+"/data"), service:$service, health_url:($url+"/api/version"), expected_version:$target,
      expected_hash:$targetHash, previous_version:$old, previous_hash:$oldHash, update_root:($dir+"/update"),
      backup_root:($dir+"/backup/result"), health_timeout:30000000000, stable_window:3000000000
    }' > "$dir/update/jobs/test/helper.json"
  sudo systemd-run --unit="$helper-$name" --no-block \
    "$dir/update/jobs/test/candidate" _self-update-helper "$dir/update/jobs/test/helper.json"
  for _ in $(seq 1 100); do
    if sudo cat "$dir/update/last-result.json" 2>/dev/null | jq -e --arg result "$result" '.status == $result' >/dev/null; then break; fi
    sleep 1
  done
  sudo cat "$dir/update/last-result.json" | jq -e --arg result "$result" '.status == $result'
  if [[ "$result" == succeeded ]]; then
    wait_version "$url" "$new_version" "$new_hash"
    sudo cmp "$candidate" "$dir/komari"
  else
    wait_version "$url" "$old_version" "$old_hash"
    sudo cmp "$previous" "$dir/komari"
  fi
  sudo grep -Fx "$name" "$dir/data/release-qualification.txt"
  check_installed "$url"
}

run_native_case success "$success" 28774 "$new_hash" succeeded
bad_hash=bad9999
[[ "$bad_hash" != "$new_hash" ]] || bad_hash=bad9998
run_native_case rollback "$rollback" 28775 "$bad_hash" rolled_back

if [[ -z "$candidate_image" ]]; then exit 0; fi

docker volume create "$volume"
run_docker() {
  docker run -d --name "$container" -p 127.0.0.1:28776:25774 -e "KOMARI_INSTALL_TOKEN=$install_token" -v "$volume:/app/data" "$1"
}
url=http://127.0.0.1:28776
run_docker "$previous_image"
initialize "$url"
wait_version "$url" "$old_version" "$old_hash"
check_installed "$url"
docker stop "$container"
docker rm "$container"
run_docker "$candidate_image"
wait_version "$url" "$new_version" "$new_hash"
check_installed "$url"
