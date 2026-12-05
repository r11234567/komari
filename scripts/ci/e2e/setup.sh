#!/usr/bin/env bash
source "$(dirname "$0")/guard.sh"
umask 077
mkdir -p "$E2E_ROOT/tls" "$E2E_ROOT/panel" "$E2E_ROOT/files" "$E2E_ARTIFACTS"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Komari-CI-only-CA \
  -keyout "$E2E_ROOT/tls/ca.key" -out "$E2E_ROOT/tls/ca.crt"
openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 \
  -keyout "$E2E_ROOT/tls/server.key" -out "$E2E_ROOT/tls/server.csr"
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$E2E_ROOT/tls/extensions"
openssl x509 -req -in "$E2E_ROOT/tls/server.csr" -CA "$E2E_ROOT/tls/ca.crt" \
  -CAkey "$E2E_ROOT/tls/ca.key" -CAcreateserial -days 1 \
  -extfile "$E2E_ROOT/tls/extensions" -out "$E2E_ROOT/tls/server.crt"
sudo install -m 0644 "$E2E_ROOT/tls/ca.crt" /usr/local/share/ca-certificates/komari-e2e.crt
sudo update-ca-certificates
mkdir -p "$HOME/.pki/nssdb"
if [[ ! -f "$HOME/.pki/nssdb/cert9.db" ]]; then
  certutil -N --empty-password -d "sql:$HOME/.pki/nssdb"
fi
certutil -A -n komari-e2e -t 'C,,' -d "sql:$HOME/.pki/nssdb" -i "$E2E_ROOT/tls/ca.crt"

# H2 is required for Agent bidirectional Connect streams. The grpc module
# proxies those paths to the server's h2c listener; ordinary browser requests
# and the raw file data plane use HTTP/1.1 without request/response buffering.
runner_user=${KOMARI_E2E_USER:-$(id -un)}
cat > "$E2E_ROOT/nginx.conf" <<NGINX
user $runner_user;
pid $E2E_ROOT/nginx.pid;
error_log $E2E_ARTIFACTS/nginx-error.log info;
events { worker_connections 256; }
http {
  log_format e2e '\$time_iso8601 \$request_method \$uri \$status upstream=\$upstream_status rt=\$request_time';
  access_log $E2E_ARTIFACTS/nginx-access.log e2e;
  client_body_temp_path $E2E_ROOT/nginx-body;
  map \$host \$split_backend {
    localhost 127.0.0.1:29454;
    default   127.0.0.1:29455;
  }
  server {
    listen 127.0.0.1:29456 ssl;
    ssl_certificate $E2E_ROOT/tls/server.crt;
    ssl_certificate_key $E2E_ROOT/tls/server.key;
    location / {
      proxy_pass http://\$split_backend;
      proxy_set_header Host \$http_host;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header X-Forwarded-Host \$http_host;
      proxy_set_header Forwarded '';
    }
  }
  server {
    listen 127.0.0.1:29443 ssl http2;
    server_name localhost;
    ssl_certificate $E2E_ROOT/tls/server.crt;
    ssl_certificate_key $E2E_ROOT/tls/server.key;
    client_max_body_size 8m;
    location = /komari.enrollment.v1.EnrollmentService/RefreshCredentials {
      default_type application/json;
      if (-f "$E2E_ROOT/entry-deny-refresh") {
        return 403 '{"code":"permission_denied","message":"synthetic entry denial"}';
      }
      proxy_pass http://127.0.0.1:29444;
      proxy_http_version 1.1;
      proxy_set_header Host \$http_host;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header X-Forwarded-Host \$http_host;
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_set_header X-Real-IP \$remote_addr;
      proxy_set_header Forwarded '';
    }
    location ~ ^/komari\\..*Service/(AttachSession|AttachFileOperations)\$ {
      grpc_pass grpc://127.0.0.1:29444;
      grpc_set_header Host \$http_host;
      grpc_set_header X-Forwarded-Proto https;
      grpc_set_header X-Forwarded-Host \$http_host;
      grpc_set_header X-Forwarded-For \$remote_addr;
      grpc_set_header X-Real-IP \$remote_addr;
      grpc_set_header Forwarded '';
      grpc_read_timeout 180s;
    }
    location / {
      proxy_pass http://127.0.0.1:29444;
      proxy_http_version 1.1;
      proxy_set_header Host \$http_host;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header X-Forwarded-Host \$http_host;
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_set_header X-Real-IP \$remote_addr;
      proxy_set_header Forwarded '';
      proxy_set_header Connection '';
      proxy_buffering off;
      proxy_request_buffering off;
      proxy_read_timeout 180s;
    }
  }
}
NGINX
cp "$E2E_ROOT/nginx.conf" "$E2E_ARTIFACTS/nginx.conf"
if [[ "${KOMARI_E2E_LOCAL:-}" = 1 ]]; then
  chown -R "$runner_user:$(id -gn "$runner_user")" "$E2E_ROOT"
fi
sudo nginx -t -c "$E2E_ROOT/nginx.conf" -p "$E2E_ROOT/"
sudo nginx -c "$E2E_ROOT/nginx.conf" -p "$E2E_ROOT/"
panel_env=(--setenv="KOMARI_TRUSTED_PROXIES=${KOMARI_TRUSTED_PROXIES:-127.0.0.1,::1}" --setenv=KOMARI_AGENT_PQ_ALLOW_LEGACY=1)
if [[ -n "${KOMARI_PUBLIC_ORIGIN:-}" ]]; then
  panel_env+=(--setenv="KOMARI_PUBLIC_ORIGIN=${KOMARI_PUBLIC_ORIGIN}")
fi
sudo systemd-run --unit=komari-e2e-panel --collect \
	--slice=komari-e2e.slice \
  --property="User=$runner_user" --property="WorkingDirectory=$E2E_ROOT/panel" \
  --property=CPUQuota=100% --property=MemoryMax=1G \
  "${panel_env[@]}" \
  "$E2E_ROOT/bin/komari" server --listen 127.0.0.1:29444
sudo systemctl set-property --runtime komari-e2e.slice CPUQuota=100% MemoryMax=1G MemorySwapMax=0
for attempt in $(seq 1 60); do
  if curl --silent --fail "$E2E_URL/api/install/status" > "$E2E_ARTIFACTS/initial-install-status.json"; then break; fi
  if [[ "$attempt" = 60 ]]; then exit 1; fi
  sleep 1
done
if [[ "${KOMARI_E2E_SKIP_CSV:-0}" != 1 ]]; then
sudo systemd-run --unit=komari-e2e-export --collect \
	--slice=komari-e2e.slice \
  --property="User=$runner_user" --property="WorkingDirectory=$E2E_ROOT/panel" \
  --property=CPUQuota=4% --property=CPUQuotaPeriodSec=100ms \
  --property=MemoryMax=128M --property=MemorySwapMax=0 \
  --setenv=GOMEMLIMIT=90MiB --setenv=GOMAXPROCS=1 \
  "$E2E_ROOT/bin/komari" export-worker --queue "$E2E_ROOT/panel/data/exports-v2" \
  --instance-cgroup="/sys/fs/cgroup$(systemctl show komari-e2e-panel.service --property=ControlGroup --value)"
for attempt in $(seq 1 30); do
  if [[ -s "$E2E_ROOT/panel/data/exports-v2/worker.json" ]]; then break; fi
  if ! systemctl is-active --quiet komari-e2e-export.service || [[ "$attempt" = 30 ]]; then
    sudo journalctl -u komari-e2e-export.service --no-pager
    exit 1
  fi
  sleep 1
done
systemctl show komari-e2e-export.service \
  --property=ControlGroup,CPUQuotaPerSecUSec,MemoryMax > "$E2E_ARTIFACTS/resource-groups.txt"
fi
systemctl show komari-e2e-panel.service komari-e2e.slice \
  --property=ControlGroup,CPUQuotaPerSecUSec,MemoryMax >> "$E2E_ARTIFACTS/resource-groups.txt"
bash "$(dirname "$0")/install-agent.sh"
