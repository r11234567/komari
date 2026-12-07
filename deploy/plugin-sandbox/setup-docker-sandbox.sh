#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="/opt/komari-plugin-sandbox"
KOMARI_IMAGE="${KOMARI_IMAGE:-ghcr.io/r11234567/komari:latest}"
KOMARI_DATA="${KOMARI_DATA:-/srv/komari/data}"
KOMARI_UID="${KOMARI_UID:-1000}"
KOMARI_GID="${KOMARI_GID:-1000}"
KOMARI_PORT="${KOMARI_PORT:-25774}"
RUN_CHECK=true

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir) TARGET_DIR="$2"; shift 2 ;;
        --image) KOMARI_IMAGE="$2"; shift 2 ;;
        --data) KOMARI_DATA="$2"; shift 2 ;;
        --uid) KOMARI_UID="$2"; shift 2 ;;
        --gid) KOMARI_GID="$2"; shift 2 ;;
        --port) KOMARI_PORT="$2"; shift 2 ;;
        --no-check) RUN_CHECK=false; shift ;;
        *)
            echo "Usage: $0 [--dir DIR] [--image IMAGE] [--data DATA_DIR] [--uid UID] [--gid GID] [--port PORT] [--no-check]" >&2
            exit 2
            ;;
    esac
done

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Run setup-docker-sandbox.sh as root (for example with sudo)." >&2
    exit 1
fi

command -v docker >/dev/null 2>&1 || { echo "docker is required." >&2; exit 1; }

if [ ! -d "$TARGET_DIR" ]; then
    if command -v komari >/dev/null 2>&1 && komari plugin-sandbox-files "$TARGET_DIR" 2>/dev/null; then
        :
    else
        echo "Pulling/reading sandbox policy files from $KOMARI_IMAGE..."
        container=$(docker create "$KOMARI_IMAGE")
        cleanup_container() { docker rm -f "$container" >/dev/null 2>&1 || true; }
        trap cleanup_container EXIT
        docker cp "$container:/usr/share/komari-plugin-sandbox" "$TARGET_DIR"
        docker rm "$container" >/dev/null 2>&1 || true
        trap - EXIT
    fi
fi

if [ ! -f "$TARGET_DIR/komari-plugin-docker.apparmor" ] || [ ! -f "$TARGET_DIR/docker-seccomp-komari.json" ]; then
    echo "Missing komari-plugin-docker.apparmor or docker-seccomp-komari.json in $TARGET_DIR" >&2
    exit 1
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

ENV_FILE="$TARGET_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" <<EOF
KOMARI_IMAGE=$KOMARI_IMAGE
KOMARI_DATA=$KOMARI_DATA
KOMARI_UID=$KOMARI_UID
KOMARI_GID=$KOMARI_GID
KOMARI_PORT=$KOMARI_PORT
EOF
    chmod 0644 "$ENV_FILE"
fi

if [ "$RUN_CHECK" = true ]; then
    (cd "$TARGET_DIR" && docker compose run --rm --no-deps komari /app/komari plugin-sandbox-check)
fi

echo "Docker plugin sandbox is configured in $TARGET_DIR. Start with:"
echo "  cd $TARGET_DIR && docker compose up -d"
