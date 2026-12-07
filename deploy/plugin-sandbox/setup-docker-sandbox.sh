#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="/opt/komari-plugin-sandbox"
KOMARI_IMAGE="${KOMARI_IMAGE:-ghcr.io/r11234567/komari:latest}"
KOMARI_DATA="${KOMARI_DATA:-/srv/komari/data}"
KOMARI_UID="${KOMARI_UID:-1000}"
KOMARI_GID="${KOMARI_GID:-1000}"
KOMARI_PORT="${KOMARI_PORT:-25774}"
RUN_CHECK=true

SET_IMAGE=false
SET_DATA=false
SET_UID=false
SET_GID=false
SET_PORT=false

usage() {
    echo "Usage: $0 [--dir DIR] [--image IMAGE] [--data DATA_DIR] [--uid UID] [--gid GID] [--port PORT] [--no-check]" >&2
}

require_arg() {
    if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Missing value for flag: $1" >&2
        usage
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir) require_arg "$@"; TARGET_DIR="$2"; shift 2 ;;
        --image) require_arg "$@"; KOMARI_IMAGE="$2"; SET_IMAGE=true; shift 2 ;;
        --data) require_arg "$@"; KOMARI_DATA="$2"; SET_DATA=true; shift 2 ;;
        --uid) require_arg "$@"; KOMARI_UID="$2"; SET_UID=true; shift 2 ;;
        --gid) require_arg "$@"; KOMARI_GID="$2"; SET_GID=true; shift 2 ;;
        --port) require_arg "$@"; KOMARI_PORT="$2"; SET_PORT=true; shift 2 ;;
        --no-check) RUN_CHECK=false; shift ;;
        *)
            usage
            exit 2
            ;;
    esac
done

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Run setup-docker-sandbox.sh as root (for example with sudo)." >&2
    exit 1
fi

command -v docker >/dev/null 2>&1 || { echo "docker is required." >&2; exit 1; }

stage_dir=$(mktemp -d)
container=""
cleanup() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf -- "$stage_dir"
}
trap cleanup EXIT

bundle_dir="$stage_dir/bundle"
if command -v komari >/dev/null 2>&1 && komari plugin-sandbox-files "$bundle_dir" 2>/dev/null; then
    :
else
    echo "Pulling/reading sandbox policy files from $KOMARI_IMAGE..."
    container=$(docker create "$KOMARI_IMAGE")
    docker cp "$container:/usr/share/komari-plugin-sandbox" "$bundle_dir"
    docker rm -f "$container" >/dev/null 2>&1 || true
    container=""
fi

if [ ! -f "$bundle_dir/komari-plugin-docker.apparmor" ] || [ ! -f "$bundle_dir/docker-seccomp-komari.json" ]; then
    echo "Missing komari-plugin-docker.apparmor or docker-seccomp-komari.json in exported sandbox bundle" >&2
    exit 1
fi

mkdir -p "$TARGET_DIR"
install -m 0644 "$bundle_dir/komari-plugin-docker.apparmor" "$TARGET_DIR/komari-plugin-docker.apparmor"
install -m 0644 "$bundle_dir/docker-seccomp-komari.json" "$TARGET_DIR/docker-seccomp-komari.json"
install -m 0755 "$bundle_dir/setup-docker-sandbox.sh" "$TARGET_DIR/setup-docker-sandbox.sh"
for optional_doc in README.md NOTICE; do
    if [ -f "$bundle_dir/$optional_doc" ]; then
        install -m 0644 "$bundle_dir/$optional_doc" "$TARGET_DIR/$optional_doc"
    fi
done
for license_file in "$bundle_dir"/LICENSE.*; do
    if [ -f "$license_file" ]; then
        install -m 0644 "$license_file" "$TARGET_DIR/$(basename "$license_file")"
    fi
done
if [ -f "$bundle_dir/compose.yml" ]; then
    if [ ! -f "$TARGET_DIR/compose.yml" ]; then
        install -m 0644 "$bundle_dir/compose.yml" "$TARGET_DIR/compose.yml"
    elif ! cmp -s "$bundle_dir/compose.yml" "$TARGET_DIR/compose.yml"; then
        install -m 0644 "$bundle_dir/compose.yml" "$TARGET_DIR/compose.yml.new"
        echo "Preserved existing $TARGET_DIR/compose.yml (wrote updated template to compose.yml.new)."
    fi
fi

if [ -d /etc/apparmor.d ] && command -v apparmor_parser >/dev/null 2>&1; then
    install -m 0644 "$TARGET_DIR/komari-plugin-docker.apparmor" /etc/apparmor.d/komari-plugin-docker
    apparmor_parser -r /etc/apparmor.d/komari-plugin-docker
    echo "Loaded /etc/apparmor.d/komari-plugin-docker"
else
    echo "Warning: /etc/apparmor.d or apparmor_parser not found; skipping AppArmor profile install." >&2
fi

if [ ! -d "$KOMARI_DATA" ]; then
    mkdir -p "$KOMARI_DATA"
    chown "$KOMARI_UID:$KOMARI_GID" "$KOMARI_DATA"
    chmod 0700 "$KOMARI_DATA"
fi

upsert_env_key() {
    local file="$1" key="$2" val="$3" tmp
    tmp=$(mktemp "$(dirname "$file")/.env.XXXXXXXX")
    awk -v k="$key" -v v="$val" '
        BEGIN { updated = 0 }
        index($0, k "=") == 1 { print k "=" v; updated = 1; next }
        { print }
        END { if (!updated) print k "=" v }
    ' "$file" > "$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$file"
}

ENV_FILE="$TARGET_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
    env_tmp=$(mktemp "$TARGET_DIR/.env.XXXXXXXX")
    cat > "$env_tmp" <<EOF
KOMARI_IMAGE=$KOMARI_IMAGE
KOMARI_DATA=$KOMARI_DATA
KOMARI_UID=$KOMARI_UID
KOMARI_GID=$KOMARI_GID
KOMARI_PORT=$KOMARI_PORT
EOF
    chmod 0644 "$env_tmp"
    mv -f "$env_tmp" "$ENV_FILE"
else
    [ "$SET_IMAGE" = true ] && upsert_env_key "$ENV_FILE" KOMARI_IMAGE "$KOMARI_IMAGE"
    [ "$SET_DATA" = true ] && upsert_env_key "$ENV_FILE" KOMARI_DATA "$KOMARI_DATA"
    [ "$SET_UID" = true ] && upsert_env_key "$ENV_FILE" KOMARI_UID "$KOMARI_UID"
    [ "$SET_GID" = true ] && upsert_env_key "$ENV_FILE" KOMARI_GID "$KOMARI_GID"
    [ "$SET_PORT" = true ] && upsert_env_key "$ENV_FILE" KOMARI_PORT "$KOMARI_PORT"
fi

if [ "$RUN_CHECK" = true ]; then
    (cd "$TARGET_DIR" && docker compose run --rm --no-deps komari /app/komari plugin-sandbox-check)
fi

echo "Docker plugin sandbox is configured in $TARGET_DIR. Start with:"
echo "  cd $TARGET_DIR && docker compose up -d"
