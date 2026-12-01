# COREVIA SOC — Security (Draft v0.1)

Dokumen ini adalah target kontrol, belum diimplementasikan dan belum diaudit. Tidak ada sistem yang aman mutlak.

## 1. Standar acuan
- OWASP ASVS 5.0.0: target **Level 2** untuk seluruh aplikasi, **Level 3** untuk autentikasi, isolasi tenant, dan secret. **(usulan)**
- OWASP Top 10:2025
- OWASP API Security Top 10 (2023)
- OWASP Top 10 for LLM Applications 2026 (Phase 3)

## 2. Kontrol OWASP Top 10:2025
| Risiko | Kontrol di COREVIA |
|---|---|
| A01 Broken Access Control | Deny by default; cek tenant + role di setiap request; `tenant_id` dari sesi, bukan dari input; RLS; test lintas tenant wajib di CI; SSRF: lihat §5 |
| A02 Security Misconfiguration | Tanpa kredensial default; security header + CSP; endpoint debug mati; plugin security OpenSearch aktif di production |
| A03 Software Supply Chain Failures | Lockfile; image di-pin dengan digest; scan dependency dan image; SBOM; secret scanning; review update |
| A04 Cryptographic Failures | TLS 1.2+ (utamakan 1.3), termasuk antar service; enkripsi at rest; library standar; rotasi key |
| A05 Injection | Query berparameter; query builder untuk OpenSearch/ClickHouse; tanpa DSL mentah dari user; output encoding; cegah CSV formula injection saat export |
| A06 Insecure Design | Threat model per fitur; abuse case; review desain sebelum implementasi |
| A07 Authentication Failures | Keycloak OIDC (Authorization Code + PKCE); MFA wajib untuk admin dan analyst; lockout/throttling; sesi dapat dicabut |
| A08 Software or Data Integrity Failures | Image dan artefak ditandatangani; branch protection; migrasi lewat review |
| A09 Security Logging & Alerting Failures | Audit append-only (PRD §12); alert untuk gagal login, akses ditolak, export besar; tanpa secret di log |
| A10 Mishandling of Exceptional Conditions | Fail closed; timeout di semua panggilan; error ke client tanpa detail internal; event gagal masuk DLQ |

## 3. API
- Otorisasi per objek, per properti, dan per fungsi (API1, API3, API5). Pakai DTO eksplisit, tanpa mass assignment.
- Rate limit, batas payload, batas rentang waktu dan jumlah hasil (API4).
- Respons dari Wazuh/SLS divalidasi seperti input tak tepercaya (API10).
- Spesifikasi OpenAPI sebagai inventaris endpoint (API9).

## 4. Isolasi tenant
- Satu lapisan akses data yang mewajibkan konteks tenant; tidak ada query tanpa itu.
- Role database aplikasi bukan superuser, bukan pemilik tabel, tanpa `BYPASSRLS`; pakai `FORCE ROW LEVEL SECURITY`.
- Nama index OpenSearch dibentuk server dari tenant sesi.
- Akses MSSP lintas tenant: grant eksplisit, berbatas waktu, tercatat.
- ID objek tenant lain dibalas 404.

## 5. Secret dan integrasi
- API key ingestion: acak, disimpan sebagai hash (lihat bawah), bisa dirotasi dan dicabut, hanya bisa menulis.
- Kredensial integrasi: envelope encryption, master key di luar database (KMS/Vault di production), tidak pernah dikembalikan sebagai plaintext.
- URL integrasi dari user: validasi skema, tolak loopback/link-local/metadata, cek ulang IP hasil DNS saat koneksi, tanpa redirect. Alamat privat (mis. Wazuh on-prem) hanya lewat allowlist yang diatur Platform Admin.
- `.env` tidak masuk git; hanya `.env.example`.

**Login:** wajib email + password. **MFA belum diwajibkan di mode development** (keputusan pemilik produk); wajib untuk admin dan analyst sebelum production. Metode yang tersedia: TOTP (aplikasi authenticator); MFA lewat email dan login Google belum dikonfigurasi.

**Hashing password: Argon2id.** Password user dikelola Keycloak dengan provider `argon2` (Argon2id); aplikasi tidak menyimpan password sendiri. Jika suatu saat aplikasi harus menyimpan password, wajib Argon2id dengan salt acak, minimal m=19 MiB, t=2, p=1. API key ingestion (acak 256-bit) di-hash dengan HMAC-SHA-256 + pepper, bukan Argon2id, karena diverifikasi di setiap request. Kredensial integrasi harus dienkripsi, bukan di-hash.

## 6. Ingestion dan isi log
Isi log dikendalikan penyerang. Batasi ukuran, kedalaman JSON, dan jumlah field (cegah mapping explosion); matikan dynamic mapping liar; parser punya timeout; UI merender sebagai teks.

## 7. AI SOC (Phase 3)
| Risiko | Kontrol |
|---|---|
| LLM01 Prompt Injection | Isi log diperlakukan sebagai data; anggap model bisa tertipu, batas ditegakkan di backend |
| LLM02 Sensitive Information Disclosure | Redaksi sebelum ke cloud AI; opsi tenant local-only |
| LLM03 Excessive Agency | Tool read-only; aksi respons butuh persetujuan manusia |
| LLM04 Supply Chain | Allowlist provider dan model |
| LLM05 Data and Model Poisoning | Tidak melatih model dari data tenant tanpa persetujuan |
| LLM06 Unbounded Consumption | Kuota token, query, dan langkah per tenant |
| LLM07 Misinformation | Setiap temuan menautkan `event_id`; pisahkan fakta dan hipotesis |
| LLM08 Hidden Context Exposure | Tanpa secret di prompt atau konteks |
| LLM09 Vector and Embedding Weaknesses | Index vektor terpisah per tenant |
| LLM10 Improper Output Handling | Output divalidasi schema; tidak dieksekusi atau dirender mentah |

AI memakai identitas user pemanggil, tidak lebih. Judul LLM Top 10 2026 diambil dari ringkasan pihak kedua (CSA); verifikasi ke dokumen resmi OWASP sebelum dipakai untuk audit.

## 8. Mode development
Port hanya di `127.0.0.1`, kredensial dev dibuat acak per mesin, hanya data sintetis. Jangan pakai data atau kredensial pelanggan.

## 9. Gate sebelum production
Test isolasi tenant lulus, SAST + scan dependency/image/secret bersih dari temuan high/critical, restore backup teruji, penetration test independen, checklist ASVS terisi.

## 10. Referensi
- https://owasp.org/Top10/2025/
- https://asvs.owasp.org/
- https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
