# COREVIA SOC — Design (Draft v0.1)

## 1. Warna
Light mode dari pemilik produk. Dark mode adalah **usulan**.

| Token | Elemen | Light | Dark (usulan) |
|---|---|---|---|
| `--background` | Main background | `#F5F0E8` | `#14100E` |
| `--card` | Card background | `#FFFCF7` | `#1F1915` |
| `--sidebar` | Sidebar | `#211914` | `#1A1410` |
| `--header` | Header | `#171513` | `#100E0C` |
| `--primary` | Burnt Orange | `#F4511E` | `#FF6A3D` |
| `--secondary` | Copper | `#B96732` | `#D0854F` |
| `--border` | Border | `#E7DED3` | `#3A2F28` |
| `--foreground` | Primary text | `#241A15` | `#F2EBE1` |
| `--link` (usulan) | Teks aksen kecil | `#B93A0E` | `#FF8A63` |

Aturan:
- `--primary` di light mode tidak dipakai untuk teks kecil (kontras kurang). Gunakan `--link`.
- Sidebar dan header tetap gelap di kedua mode, jadi teks di atasnya selalu terang.
- Severity punya token sendiri, terpisah dari warna brand, dan selalu disertai label/ikon.

## 2. Tipografi
| Peran | Font |
|---|---|
| Heading | Playfair Display (judul halaman dan section saja) |
| Body, tabel, label | Inter |
| Metrik | Inter (tabular numbers) |
| Log mentah, IP, hash, query | JetBrains Mono |

Font di-host sendiri, tanpa CDN pihak ketiga.

## 3. Karakter dashboard
**TBD** — menunggu isi dari pemilik produk.

## 4. Layout dan navigasi
Sidebar kiri, header atas, area konten berbasis card. Menu mengikuti PRD §11.1 dan disaring sesuai permission (penyembunyian menu bukan kontrol keamanan; API tetap memeriksa).

Nama tenant aktif selalu terlihat di header, terutama untuk operator MSSP.

## 5. Settings > Appearance
- Mode: Light / Dark / System, disimpan per user (MVP).
- Density: Comfortable / Compact (MVP).
- Preset aksen: setelah MVP.
- Branding per tenant: Phase 4.

Implementasi: CSS variables, Tailwind, shadcn/ui, `next-themes`.

## 6. Aturan UI
- Target aksesibilitas WCAG 2.2 AA.
- Setiap view punya state loading, kosong, error, dan data basi.
- Waktu ditampilkan dengan zona waktu yang jelas.
- Isi log dirender sebagai teks polos, tidak pernah sebagai HTML atau Markdown.
- Aksi merusak butuh konfirmasi yang menyebut nama tenant dan objek.

## 7. UI library dan background
Sumber komponen pilihan pemilik produk:
- Aceternity UI: https://ui.aceternity.com/blocks/backgrounds
- React Bits, Acid Squares: https://reactbits.dev/backgrounds/acid-squares

shadcn/ui tetap jadi komponen dasar (tabel, form, dialog). Dua library di atas untuk lapisan visual.

Penempatan **(usulan)**:
| Area | Background |
|---|---|
| Login, onboarding, halaman kosong, landing | Animasi penuh (Acid Squares / Aceternity) |
| Header Overview | Halus, opacity rendah |
| Log Explorer, tabel, dashboard, insiden | Polos, tanpa animasi |

Aturan:
- Warna komponen diganti ke token §1.
- Hormati `prefers-reduced-motion`; sediakan opsi mematikan animasi di Settings > Appearance.
- Lazy-load, jeda saat tab tidak terlihat, ada fallback statis. Uji di laptop tanpa GPU kuat.
- Kode disalin ke repo dan ditinjau; aset di-host sendiri; tidak melonggarkan CSP demi efek visual.
- Teks di atas background tetap memenuhi kontras WCAG AA.
- Teks pada tombol `--primary` memakai `#241A15` (kontras 4,9:1), bukan putih (3,5:1).

Login (2026-12-01): form ada di Keycloak (`deploy/dev/keycloak-theme/corevia`, template disalin dari `keycloak.v2` 26.8.0, cek ulang saat upgrade). Panel brand gelap + kotak animasi CSS murni (bukan Acid Squares, karena Keycloak tidak memuat bundle React), font Inter/Playfair di-host di tema, pemilih bahasa berupa ikon di kanan atas. `/login?error=1` di web memakai gaya yang sama. `login-background.tsx` dan `AcidSquares.tsx` saat ini tidak dipakai.

Kebutuhan teknis: komponen Aceternity memakai React 19, Tailwind CSS v4, dan `motion`. Dependensi Acid Squares belum diverifikasi.

Lisensi (cek ulang sebelum rilis):
- React Bits: MIT + Commons Clause. Boleh dipakai di produk komersial; komponennya tidak boleh dijual atau didistribusikan ulang.
- Aceternity: boleh untuk end product; source tidak boleh didistribusikan ulang. Sebagian block berbayar (Pro).
- Distribusi on-premise (source atau bundle sampai ke pelanggan) perlu ditinjau secara legal untuk keduanya.

## 8. Bahasa
- Inggris (default) dan Indonesia. Kamus: `apps/web/src/lib/i18n/dictionaries.ts`; kunci `en` dicek TypeScript agar sama dengan `id`.
- Pilihan bahasa disimpan di cookie `corevia_locale` (per browser), diteruskan ke Keycloak lewat `ui_locales`.
- Isi log tidak diterjemahkan. Label severity (Critical/High/Medium/Low) tetap bahasa Inggris di kedua bahasa.
- Format angka dan tanggal mengikuti bahasa; zona waktu tetap WIB.
