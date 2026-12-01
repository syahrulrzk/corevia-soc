#!/usr/bin/env bash
# Build lalu jalankan web (127.0.0.1:13000). "web.sh stop" untuk mematikan.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
run="$dev_dir/.run"; mkdir -p "$run"
pid=$(ss -ltnp | sed -n 's/.*127.0.0.1:13000 .*pid=\([0-9]*\).*/\1/p')
[[ -n $pid ]] && kill "$pid"
[[ ${1:-} == stop ]] && exit 0
if [[ -n $(env_get PUBLIC_HOST) ]]; then
  # Server web harus mempercayai CA lokal Caddy saat menghubungi Keycloak.
  docker cp corevia-soc-dev-proxy-1:/data/caddy/pki/authorities/local/root.crt "$run/caddy-root.crt" >/dev/null
  export NODE_EXTRA_CA_CERTS="$run/caddy-root.crt"
fi
cd "$root_dir/apps/web"
pnpm build >"$run/web-build.log" 2>&1 || { tail -20 "$run/web-build.log"; exit 1; }
setsid nohup pnpm start >"$run/web.log" 2>&1 &
echo "web jalan; log $run/web.log"
