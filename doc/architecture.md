# COREVIA SOC — Architecture (Draft v0.1)

Acuan: `prd-v1.md`. Cakupan detail: Phase 1 (MVP), mode development. Keputusan bertanda **(usulan)** belum disetujui.

## 1. Prinsip
1. Isolasi tenant ditegakkan di server, di setiap lapis.
2. Data yang sudah diterima tidak boleh hilang.
3. Semua akses data lewat backend. UI dan AI tidak menyentuh database langsung.
4. Mulai sederhana: modular monolith + worker, dipecah jika benchmark menuntut. **(usulan)**

## 2. Komponen
```
Sumber (Wazuh, REST) ──> ingest-api (Go) ──> Redpanda ──> worker (Go) ──> OpenSearch
                              │                              │  └─ gagal ──> DLQ
                              └── PostgreSQL <───────────────┘
Browser ──> web (Next.js) ──> core-api (Go) ──> PostgreSQL / OpenSearch / Redis
                 └── login ──> Keycloak (OIDC)
Phase 2: ClickHouse, S3-compatible storage      Phase 3: ai-service (FastAPI) ──> core-api
```

| Service | Tugas |
|---|---|
| `web` | UI dan sesi browser (pola BFF: token tidak disimpan di browser) |
| `core-api` | Tenant, user, RBAC, pencarian, integrasi, audit |
| `ingest-api` | Terima event, autentikasi sumber, validasi, publish |
| `worker` | Parse, normalisasi, dedup, index, DLQ, retensi, pull Wazuh |
| `ai-service` | Phase 3. Hanya memanggil tool read-only di `core-api` |

## 3. Alur ingestion
1. Sumber mengirim batch dengan API key per integrasi. Tenant ditentukan dari key, **bukan dari isi payload**.
2. `ingest-api` membatasi ukuran dan rate, lalu publish ke topic `events.raw`.
3. Balas sukses hanya setelah broker meng-ack.
4. `worker` menormalisasi (schema PRD §5.5), menyimpan `raw_event`, lalu index.
5. `event_id` deterministik (hash tenant + sumber + id asli/payload) sehingga retry tidak membuat duplikat.
6. Offset di-commit setelah index berhasil. Event rusak masuk `events.dlq`.

Wazuh: push (`source_type=wazuh` lewat ingest-api) atau pull dari Wazuh Indexer. Pull (migrasi 013): **live dulu** (maju dari 1 jam sebelum tarikan pertama, lalu real-time), **riwayat menyusul** (mundur dari titik live sampai `backfill_days` = 0/1/7/30/90 hari, tidak melewati retensi tenant). Keduanya membaca `wazuh-alerts-*` berurutan (`timestamp`, `id`) dengan `search_after`; hasil sebagian (shard gagal/timeout) dianggap error, bukan data habis. Worker publish ke `events.raw` (normalisasi sama dengan push), lalu menyimpan checkpoint di `wazuh_pull_sources` setelah broker meng-ack. Alert yang lebih baru dari 30 detik ditunda supaya alert terlambat tidak terlewat.

## 4. Data
| Store | Isi | Isolasi tenant **(usulan)** |
|---|---|---|
| PostgreSQL | tenant, user, role, integrasi, insiden, audit | kolom `tenant_id` + Row-Level Security |
| OpenSearch | event raw + normalized | data stream per tenant: `events-<tenant_uuid>` |
| Redis | sesi, cache, rate limit | prefix key per tenant |
| Redpanda | buffer event | `tenant_id` di header yang diisi server |
| ClickHouse (P2) | agregasi | filter wajib + row policy |
| Object storage (P2) | arsip, export, evidence | prefix per tenant |

Data stream per tenant memudahkan retensi dan penghapusan, tetapi jumlah shard naik seiring jumlah tenant. Perlu diuji sebelum menargetkan ratusan tenant.

Retensi MVP: `tenants.retention_days` (7/14/30/60/90/180/365, default 30). Worker menghapus index harian `events-<tenant>-YYYY.MM.dd` yang tanggalnya lebih tua dari batas itu (UTC), dicek tiap `RETENTION_INTERVAL` (default 1 jam). Tidak memakai ISM karena ISM menghitung umur dari waktu index dibuat, bukan tanggal event.

## 5. Mode development
PostgreSQL 16 memakai instalasi di host; dependency lain jalan di Docker Compose; kode aplikasi jalan di host (hot reload). Port container dan aplikasi hanya di `127.0.0.1`.

| Service | Port host | Batas memori |
|---|---|---|
| PostgreSQL (host) | 5432 | - |
| OpenSearch (single node) | 19200 | 2 GB (heap 1 GB) |
| Redpanda | 19092 | 1 GB |
| Redis | 16379 | 256 MB |
| Keycloak (`start-dev`) | 18080 | 1 GB |
| web / core-api / ingest-api | 13000 / 18000 / 18001 | - |

Port digeser karena 3000 dan 6379 sudah terpakai di mesin dev. Database `corevia_soc`: `corevia_owner` untuk migrasi, `corevia_app` untuk aplikasi (dibuat oleh `deploy/dev/init-db.sh`). Keycloak hanya jalan dengan profile `auth`. Mode ini bukan konfigurasi production.

## 6. Struktur repo **(usulan)**
```
apps/web            Next.js
services/           Go: cmd/{core-api,ingest-api,worker}, internal/
services-ai/        FastAPI (Phase 3)
deploy/dev/         docker-compose.yml, .env.example
migrations/         SQL
doc/
```

## 7. Keputusan terbuka
Model deployment production, kapasitas ingestion, target latency/SLA, RPO/RTO, format detection rule (kandidat: Sigma), model akses MSSP.

SSO: PRD §5.1 mewajibkan OIDC/SSO, roadmap menaruh SSO di Phase 4. Usulan: OIDC via Keycloak sejak Phase 1, federasi ke IdP pelanggan di Phase 4.

## 8. SOAR (usulan, di luar MVP)
Belum diputuskan: modul native atau integrasi engine eksternal (Shuffle, Cortex, TheHive). Usulan: integrasikan engine eksternal lewat adapter; kebijakan, approval, dan audit tetap di COREVIA. Sebelum blocking otomatis wajib ada approval, allowlist aset kritis, TTL, rollback, idempotency, dan audit. Cek lisensi tiap engine sebelum dipakai.

## 9. Status implementasi (2026-11-30)
- Ada: tabel `tenants`, `users`, `memberships`, `audit_log` dengan RLS; login OIDC + PKCE; sesi di Redis; dashboard (data demo).
- **Penyimpangan sementara (sedang dipindah):** sebagian `web` masih mengakses PostgreSQL/OpenSearch langsung. Sudah lewat `core-api`: daftar tenant user (`requireTenant`), Log Explorer (sumber + pencarian + audit `log.search`), Incidents (daftar, detail, buat, ubah, catatan), Integrations (daftar, tambah Wazuh, uji koneksi, agent), dan pembuatan tenant.
- Platform Admin melihat semua tenant lewat policy RLS, tanpa `BYPASSRLS`. Akses permanen ini perlu dibandingkan dengan aturan grant berbatas waktu untuk operator MSSP (security.md §4).
- RLS melindungi dari bug query, bukan dari server aplikasi yang sudah diambil alih (server yang mengisi konteks user).
- Belum: audit akses per tenant, manajemen user di UI, penegakan role selain visibilitas tenant, MFA wajib untuk analyst, pencabutan sesi saat user dinonaktifkan di Keycloak.
- Ingestion: `ingest-api` -> Redpanda -> `worker` -> OpenSearch sudah jalan; sumber `generic` dan `wazuh` (push). Dashboard membaca data ini (event masih sintetis).
- Penyimpangan dari §4: index harian `events-<tenant>-YYYY.MM.dd`, bukan data stream (dedup lewat `_id` + `create`).
- Belum: pemantauan DLQ, TLS antar service, `web` juga masih membaca OpenSearch langsung.
- Log Explorer: `/explorer` (filter, cari teks, raw + normalized, audit `log.search`). Belum: saved query, riwayat pencarian, export.
- UI: shell baru (sidebar bergrup + ikon, topbar dengan pencarian global). Halaman: Overview, Dashboard, Log Explorer, Security Analytics, Integrations, Audit Log, Users, Tenants, Appearance. AI SOC, Incidents, Threat Intel, Reports masih halaman 'Segera'. Platform Admin membaca semua user/audit lewat `app_is_platform_admin()` (migrasi 003).
- Incidents (migrasi 004): buat dari alert/event, status New→Closed, severity, assignee, catatan, event terkait, timeline dari `audit_log`. Mutasi lewat Server Actions; izin ditegakkan di DB (`app_can_write()`: viewer hanya baca, tanpa DELETE, kolom UPDATE dibatasi, assignee wajib anggota non-viewer). Nomor `INC-xxxx` per tenant.
- Bahasa default: Inggris.
- Retensi (migrasi 005): diubah lewat `app_set_retention()` (Platform Admin atau Tenant Admin, masuk `audit_log`), memperpendek wajib ketik slug tenant. Penegakan oleh worker, tercatat di `retention_runs`. `RETENTION_DRY_RUN=1` hanya mencatat. Tier warm/cold, archive, dan secure deletion: Phase 2.
- **Celah retensi:** worker memakai role `corevia_app` yang sama dengan web, jadi web secara teknis bisa memanggil `app_record_retention_run()`. Perlu role DB khusus worker. Event terlambat untuk tanggal yang sudah kedaluwarsa akan membuat index baru yang dihapus lagi pada sweep berikutnya.
- Wazuh pull (migrasi 006): dibuat lewat `ingestctl -pull-url`. Password indexer dienkripsi AES-256-GCM (terikat ke id integrasi) dengan `INTEGRATION_SECRET_KEY`, yang hanya dimiliki worker dan ingestctl. Role aplikasi hanya membaca kolom status. Redirect dari indexer ditolak. `insecure_tls` hanya berlaku jika `WAZUH_ALLOW_INSECURE=1`.
- **Batas Wazuh pull:** alert yang masuk indexer lebih dari 30 detik setelah `timestamp`-nya bisa terlewat. Belum ada UI untuk membuat atau mengubah integrasi pull. `app_wazuh_pull_due()` mengembalikan ciphertext ke role `corevia_app` (aman selama web tidak memegang kunci, tetapi role khusus worker tetap perlu).
- core-api (Go, 127.0.0.1:18000): web meneruskan access token Keycloak milik user (disimpan di sesi Redis, di-refresh otomatis; umur 5 menit). core-api memverifikasi JWT sendiri (RS256 lewat JWKS, issuer, `azp`, `typ=Bearer`, exp) lalu memetakan `sub` ke user; data tetap dibatasi RLS. Tenant tanpa akses dijawab 404. Endpoint: `GET /v1/me`, `GET /v1/tenants/{id}/sources`, `POST /v1/tenants/{id}/events/search`, `GET /v1/tenants/{id}/events/{event}`, `GET|POST /v1/tenants/{id}/incidents`, `GET|PATCH /v1/tenants/{id}/incidents/{incident}`, `POST .../incidents/{incident}/notes`. Tes: `deploy/dev/test-core-api.sh`.
- Belum lewat core-api: Dashboard, Overview, Security Analytics, Audit Log, Users, daftar Tenants dan retensi, dan audit tampilan halaman (`auditView`). Logout di Keycloak baru berlaku di core-api setelah access token habis (maks. 5 menit); sesi COREVIA berakhir saat refresh ditolak.
- Migrasi 007: `app_display_name()` dan `app_assignable_users()`. Sebelumnya nama Platform Admin sebagai assignee/pembuat tampil "—" bagi anggota tenant karena RLS `users`; fungsi ini hanya mengembalikan username untuk anggota tenant aktif atau Platform Admin.
- Wazuh (migrasi 008-009): tenant mapping per integrasi (`all` / `group` lewat Wazuh API / `ids`). Pull hanya menarik alert agent milik tenant; pull **dihentikan** bila mapping tumpang tindih dengan integrasi lain pada indexer + pola index yang sama, atau bila mapping group/ids belum punya agent. Worker menyinkronkan agent dari Wazuh API tiap 5 menit dan menjalankan tes koneksi yang diminta dari UI (Platform Admin, Tenant Admin, Security Engineer; tercatat `integration.test`). Kategori alert: `file_integrity`, `vulnerability`, `configuration_assessment`, `authentication`, `rootcheck`, `web`, `intrusion_detection`.
- Membuat tenant (Platform Admin) dan integrasi Wazuh (Platform Admin, Tenant Admin, Security Engineer) dari UI lewat `app_create_tenant()` / `app_create_wazuh_integration()`, tercatat di audit tanpa kredensial. **core-api kini memegang `INTEGRATION_SECRET_KEY`** untuk mengenkripsi kredensial saat dibuat; web tetap tidak.
- Koneksi keluar ke URL buatan user (indexer, Wazuh API) lewat `netguard`: loopback, link-local (termasuk metadata cloud), 0.0.0.0/8, dan multicast ditolak saat dial (tahan DNS rebinding); alamat infrastruktur lain bisa ditambah di `WAZUH_DENY_CIDRS`. Alamat privat LAN diizinkan. `WAZUH_ALLOW_LOOPBACK=1` hanya untuk uji.
- CRUD (migrasi 010-011): ubah nama tenant (Platform Admin/Tenant Admin), hapus tenant (Platform Admin, wajib ketik slug), ubah/aktif-nonaktif/hapus integrasi (wajib ketik nama). Tenant dihapus secara lunak (`deleted_at`) karena `audit_log` append-only merujuknya: tenant hilang dari semua akses (RLS + `app_current_tenant`), integrasinya dihapus, dan worker membersihkan semua index event-nya pada putaran retensi berikutnya (maks. 1 jam). Slug tenant terhapus tetap tidak bisa dipakai ulang.
- Belum: integrasi push (API key) dari UI, penambahan anggota tenant dari UI, pemulihan tenant terhapus. Agent yang baru masuk grup setelah checkpoint tidak ditarik mundur.
- AI SOC (migrasi 016-017): **tidak** sebagai `ai-service` FastAPI terpisah, melainkan di `core-api` (`cmd/core-api/ai.go`) dengan gateway `internal/aigw`. Alasan: tool AI harus berjalan sebagai user yang bertanya lewat `tenantTx` + RLS yang sama dengan endpoint lain; layanan terpisah berarti meneruskan identitas user dan menduplikasi otorisasi. Provider per tenant (Anthropic lewat SDK resmi; OpenAI, Gemini, dan server OpenAI-compatible lewat Chat Completions), opt-in per tenant, API key terenkripsi (`ai:<tenant>`), deteksi model dari API provider, 5 tool baca-saja, redaksi kredensial sebelum data dikirim ke provider, batas 10 langkah/150 detik/12 KB per hasil tool, kuota harian per tenant, percakapan hanya terlihat pemiliknya, audit `ai.ask` (pertanyaan + tool + parameter) dan `ai.settings` (tanpa key). Base URL OpenAI-compatible diblokir ke alamat internal lewat `netguard`.
- Deteksi otomatis (migrasi 018): worker menjalankan aturan per tenant tiap menit (`cmd/worker/detect.go`, logika di `internal/detect`) sebagai query OpenSearch pada jendela waktu aturan, bukan pada stream Kafka, sehingga event yang terlambat masuk tetap terhitung dan aturan baru langsung berlaku untuk data yang ada. Jenis: *threshold* (filter + ambang per grup: IP/host/sumber/kategori/taktik) dan *ioc* (semua IOC aktif tenant, logika bersama `internal/iocmatch`). Hasil dicatat lewat `app_record_alert`: alert terbuka untuk aturan + grup yang sama dalam `suppress_minutes` diperbarui (jumlah = maksimum, bukan dijumlah, karena jendela bergeser), selain itu alert baru dan notifikasi dikirim (`internal/notify`: webhook ber-HMAC, Telegram; URL webhook lewat `netguard`, error transport tidak memuat URL/token). Secret channel dienkripsi terikat `notify:<channel_id>`. Kegagalan shard OpenSearch = error aturan (`last_error`), bukan "tidak ada kejadian".
- Teks pencarian (Explorer, AI, aturan) melewati `internal/querytext`: `simple_query_string` memakai `|`/`+`/`-`, bukan kata OR/AND/NOT; tanpa terjemahan, `"a" OR "b"` selalu kosong.
- **Celah yang sama dengan retensi/Wazuh pull:** fungsi worker deteksi (`app_detection_due`, `app_record_alert`, `app_notification_targets`, ...) dapat dipanggil role `corevia_app` yang juga dipakai web. Perlu role DB khusus worker sebelum production.
