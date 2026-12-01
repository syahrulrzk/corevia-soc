# COREVIA SOC

Dokumen: `doc/` (PRD, architecture, design, security).

## Mode development
```bash
# sekali saja: salin deploy/dev/.env.example ke .env, isi password acak
./deploy/dev/init-db.sh                      # database + user di PostgreSQL host (minta sudo)
cd deploy/dev && docker compose up -d        # OpenSearch, Redpanda, Redis
docker compose --profile auth up -d          # + Keycloak (wajib untuk login)
cd ../.. && ./deploy/dev/migrate.sh          # tabel + Row-Level Security
./deploy/dev/setup-keycloak.sh               # realm, user administrator, service account undang user, apps/web/.env.local
./deploy/dev/test-isolation.sh               # tes akses silang tenant
./deploy/dev/services.sh start               # core-api (:18000), ingest-api (:18001), worker (+ retensi, Wazuh pull)
./deploy/dev/test-core-api.sh                # tes isolasi tenant lewat core-api
python3 deploy/dev/simulate.py               # event sintetis (butuh deploy/dev/.run/sim.keys)
cd apps/web && pnpm install && pnpm dev   # http://127.0.0.1:13000
```
Login: email di `ADMIN_EMAIL`, password awal `ADMIN_INITIAL_PASSWORD` di `deploy/dev/.env` (wajib diganti; MFA belum diaktifkan).
Konfigurasi ini hanya untuk development.

## Kirim log
```bash
(cd services && OWNER_DATABASE_URL=... INGEST_KEY_PEPPER=... go run ./cmd/ingestctl -tenant demo-a -name "Wazuh X" -type wazuh)
curl -H "Authorization: Bearer <key>" --data '[{...}]' http://127.0.0.1:18001/v1/events
# Wazuh pull (worker menarik dari Wazuh Indexer; password lewat env, bukan argumen)
(cd services && OWNER_DATABASE_URL=... INTEGRATION_SECRET_KEY=... WAZUH_PASSWORD=... go run ./cmd/ingestctl \
  -tenant demo-a -name "Wazuh Indexer" -pull-url https://<indexer>:9200 -pull-user <user-read-only> -pull-ca ca.pem)
```

## Akses dari komputer lain (HTTPS)
Isi `PUBLIC_HOST` (IP server) dan `KC_HOSTNAME_URL=https://<IP>:18443` di `deploy/dev/.env`, lalu:
```bash
(cd deploy/dev && docker compose --profile auth --profile lan up -d)
./deploy/dev/setup-keycloak.sh && ./deploy/dev/web.sh
sudo ufw allow from <subnet> to <IP> port 13443,18443 proto tcp
```
Buka `https://<IP>:13443`. Sertifikat dari CA lokal; browser akan memperingatkan sampai `deploy/dev/.run/caddy-root.crt` dipercaya.
