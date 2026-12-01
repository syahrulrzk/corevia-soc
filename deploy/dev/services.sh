#!/usr/bin/env bash
# start | stop core-api, ingest-api, dan worker (mode development).
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
run="$dev_dir/.run"; mkdir -p "$run"
stop() {
  for s in core-api ingest-api worker; do
    [[ -f $run/$s.pid ]] && kill "$(cat "$run/$s.pid")" 2>/dev/null || true
    rm -f "$run/$s.pid"
  done
}
case "${1:-start}" in
  stop) stop ;;
  start)
    stop
    grep -q '^INGEST_KEY_PEPPER=' "$dev_dir/.env" || echo "INGEST_KEY_PEPPER=$(openssl rand -hex 32)" >> "$dev_dir/.env"
    export INGEST_KEY_PEPPER="$(env_get INGEST_KEY_PEPPER)"
    # Kunci kredensial integrasi (Wazuh pull). Hanya untuk worker/ingestctl, tidak untuk web.
    grep -q '^INTEGRATION_SECRET_KEY=' "$dev_dir/.env" || echo "INTEGRATION_SECRET_KEY=$(openssl rand -hex 32)" >> "$dev_dir/.env"
    export INTEGRATION_SECRET_KEY="$(env_get INTEGRATION_SECRET_KEY)"
    # Opsi "lewati verifikasi TLS" pada integrasi hanya berlaku jika ini 1 (lihat deploy/dev/.env).
    export WAZUH_ALLOW_INSECURE="$(env_get WAZUH_ALLOW_INSECURE)"
    export DATABASE_URL="postgresql://$(env_get DB_APP_USER):$(env_get DB_APP_PASSWORD)@$(env_get DB_HOST):$(env_get DB_PORT)/$(env_get DB_NAME)?pool_max_conns=5"
    # core-api memverifikasi access token Keycloak: issuer publik (sama dengan web), JWKS lewat port internal.
    export OIDC_ISSUER="$(sed -n 's/^OIDC_ISSUER=//p' "$root_dir/apps/web/.env.local")"
    export OIDC_CLIENT_ID="$(sed -n 's/^OIDC_CLIENT_ID=//p' "$root_dir/apps/web/.env.local")"
    export OIDC_JWKS_URL="http://127.0.0.1:18080/realms/corevia/protocol/openid-connect/certs"
    # Undang user dari UI: core-api membuat akun lewat service account corevia-admin (setup-keycloak.sh).
    export KC_ADMIN_URL="http://127.0.0.1:18080" KC_REALM=corevia KC_ADMIN_CLIENT_ID=corevia-admin
    export KC_ADMIN_CLIENT_SECRET="$(env_get KC_ADMIN_CLIENT_SECRET)"
    # Link di notifikasi alert (worker).
    export APP_URL="$(sed -n 's/^APP_URL=//p' "$root_dir/apps/web/.env.local")"
    (cd "$root_dir/services" && go build -o "$run/bin/" ./cmd/...)
    for s in core-api ingest-api worker; do
      setsid nohup "$run/bin/$s" >"$run/$s.log" 2>&1 &
      echo $! > "$run/$s.pid"
    done
    echo "jalan; log di $run/" ;;
  *) echo "pakai: $0 start|stop" >&2; exit 1 ;;
esac
