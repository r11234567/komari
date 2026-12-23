#!/bin/sh
set -eu

if [ "$(id -u)" -eq 0 ]; then
  mkdir -p /app/data
  chown -R 1000:1000 /app/data
  chmod 0700 /app/data
  exec su-exec 1000:1000 "$@"
fi

exec "$@"
