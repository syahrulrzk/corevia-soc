# COREVIA SOC
## PRODUCT REQUIREMENTS DOCUMENT (PRD)

**Document Version:** 1.1  
**Document Status:** Product Draft  
**Product:** COREVIA SOC  
**Product Category:** Intelligent Security Operations & Log Management Platform  
**Brand:** COREVIA  
**Tagline:** Connecting Technology. Enabling Intelligence.

---

# 1. EXECUTIVE SUMMARY

## 1.1 Product Overview

COREVIA SOC merupakan platform Security Operations Center (SOC) yang dirancang untuk mengumpulkan, menyimpan, mengelola, memantau, menganalisis, dan menginvestigasi data keamanan serta infrastruktur dari berbagai sumber dalam satu sistem terpusat.

COREVIA SOC menggabungkan centralized log management, security analytics, threat detection, incident management, dan Artificial Intelligence (AI) dalam satu platform.

Platform menggunakan arsitektur multi-tenant sehingga satu instalasi dapat melayani banyak organisasi dengan isolasi data, akses, dan konfigurasi masing-masing tenant.

COREVIA SOC juga memiliki AI SOC Engine yang berfungsi sebagai intelligent security analyst untuk membantu analis memahami aktivitas keamanan, menghubungkan event lintas sumber, melakukan threat hunting, dan menyusun hasil investigasi berdasarkan bukti.

## 1.2 Product Vision

Menjadi platform intelligent SOC yang mampu menyatukan seluruh sumber data keamanan dan infrastruktur, serta mengubah data tersebut menjadi security intelligence yang dapat ditindaklanjuti.

## 1.3 Product Mission

- Menyediakan centralized log management.
- Mengintegrasikan berbagai teknologi keamanan dan infrastruktur.
- Memberikan visibilitas keamanan secara terpusat.
- Mengotomatisasi proses analisis dan investigasi menggunakan AI.
- Mendukung operasional SOC untuk organisasi dan MSSP.
- Menyediakan platform yang fleksibel untuk deployment on-premise, cloud, dan hybrid.

## 1.4 Product Positioning

**AI-Powered Security Operations & Log Intelligence Platform**

COREVIA SOC bukan sekadar dashboard monitoring atau visualisasi log. Produk ini merupakan platform pengelolaan data keamanan yang memiliki intelligence engine untuk membantu proses analisis, korelasi, investigasi, dan pengambilan keputusan.

---

# 2. PRODUCT OBJECTIVES

COREVIA SOC memiliki tujuan utama:

1. Menyediakan sistem centralized log management.
2. Mendukung integrasi multi-source.
3. Mendukung multi-tenant architecture.
4. Menyediakan pencarian log secara cepat dan fleksibel.
5. Menyediakan security analytics dan event correlation.
6. Mengembangkan AI SOC untuk analisis dan investigasi.
7. Menyediakan incident management.
8. Mendukung threat hunting dan threat intelligence.
9. Menyediakan reporting dan audit trail.
10. Mendukung deployment enterprise dan MSSP.

## 2.1 Success Metrics

| Area | Indikator keberhasilan |
|---|---|
| Log ingestion | Event diterima dan diproses secara konsisten |
| Data isolation | Tidak ada akses data lintas tenant tanpa izin |
| Log management | Raw dan normalized logs dapat dikelola |
| Integration | Wazuh dan Alibaba WAF/SLS terintegrasi |
| Log search | Pencarian dan filtering berdasarkan waktu dan atribut |
| AI SOC | AI menghasilkan analisis dengan bukti pendukung |
| Incident management | Insiden dapat dibuat, ditugaskan, dan dilacak |
| Retention | Retensi dapat dikonfigurasi per tenant |
| Auditability | Aktivitas penting tercatat |
| Availability | Memiliki target SLA dan mekanisme recovery |

Target numerik seperti ingestion throughput, query latency, dan SLA ditentukan melalui technical design dan performance testing.

---

# 3. TARGET USERS

## 3.1 User Segments

### Platform Administrator
Mengelola keseluruhan platform, tenant, resource, konfigurasi global, dan kesehatan layanan.

### Tenant Administrator
Mengelola organisasi, pengguna, integrasi, retensi, dan konfigurasi tenant.

### SOC Analyst
Melakukan monitoring, pencarian log, investigasi, threat hunting, dan pengelolaan insiden.

### Security Engineer
Menganalisis event keamanan, mengelola detection rules, dan mengevaluasi ancaman.

### Infrastructure Engineer
Memantau kondisi server, jaringan, aplikasi, container, dan infrastruktur.

### Viewer / Management
Melihat dashboard, laporan, tren keamanan, dan status operasional.

---

# 4. PRODUCT SCOPE

## 4.1 Core Product Modules

COREVIA SOC terdiri dari modul berikut:

1. Authentication & Authorization
2. Multi-Tenant Management
3. Centralized Log Management
4. Log Ingestion Management
5. Log Explorer
6. Security Analytics
7. Threat Detection & Correlation
8. Integration Management
9. Incident Management
10. AI SOC Engine
11. Threat Intelligence
12. Reporting & Audit
13. Platform Administration

## 4.2 Out of Scope for Initial Release

Fitur berikut bukan persyaratan wajib MVP:

- Menggantikan seluruh fungsi Wazuh.
- Membuat endpoint protection agent sendiri.
- Mengembangkan firewall engine sendiri.
- Automatic blocking tanpa persetujuan.
- Full SOAR orchestration.
- Automated vulnerability remediation.
- Advanced billing marketplace.
- Pengembangan threat intelligence feed komersial sendiri.

Fitur dapat dimasukkan ke roadmap berikutnya.

---

# 5. FUNCTIONAL REQUIREMENTS

## 5.1 Authentication & Authorization

Sistem harus menyediakan:

- Login dan logout.
- User management.
- Role-Based Access Control (RBAC).
- Session management.
- Password policy.
- API authentication.
- Audit aktivitas autentikasi.
- Dukungan OIDC dan SSO.

### Role Definition

| Role | Hak akses |
|---|---|
| Platform Admin | Mengelola seluruh platform |
| Tenant Admin | Mengelola tenant sendiri |
| SOC Analyst | Investigasi dan incident handling |
| Security Engineer | Analisis dan konfigurasi security |
| Viewer | Akses baca sesuai izin |

Setiap permintaan API harus melewati autentikasi dan authorization.

## 5.2 Multi-Tenant Management

COREVIA SOC wajib mendukung banyak organisasi dalam satu platform.

Setiap tenant memiliki:

- Tenant ID unik.
- User dan role.
- Dashboard.
- Integrasi sumber data.
- Log dan event.
- Incident.
- Retention policy.
- AI context.
- Usage dan storage metrics.
- Notification configuration.

### Tenant Isolation

Isolasi wajib diterapkan pada:

- Authentication dan authorization.
- Backend API.
- Log ingestion.
- OpenSearch.
- ClickHouse.
- AI query dan context.
- Incident management.
- Reporting dan export.
- Audit trail.

Tenant tidak boleh dapat membaca, mengubah, menghapus, atau mengekspor data tenant lain tanpa otorisasi yang sah.

### Tenant Deployment Models

**Shared Infrastructure:** Banyak tenant menggunakan infrastruktur bersama dengan isolasi logis.

**Dedicated Infrastructure:** Tenant tertentu memperoleh deployment atau resource terpisah.

**MSSP Management:** Pengelolaan beberapa organisasi oleh operator MSSP dengan hak akses lintas tenant yang terkontrol dan tercatat.

## 5.3 Centralized Log Management

Modul utama yang bertugas menerima dan mengelola data log dari berbagai sumber.

### Functional Requirements

- Menerima log dari berbagai sumber.
- Menyimpan raw log.
- Melakukan parsing dan normalization.
- Menambahkan metadata.
- Mengelompokkan event berdasarkan tenant.
- Menyimpan source timestamp dan ingestion timestamp.
- Mendeteksi kegagalan ingestion.
- Mendukung pencarian log.
- Mengelola retensi.
- Mengarsipkan log.
- Mendukung export.
- Menyediakan penggunaan storage per tenant.

### Supported Log Sources

| Category | Source |
|---|---|
| SIEM | Wazuh |
| WAF | Alibaba Cloud WAF |
| Firewall | FortiGate, Sophos, pfSense |
| Network | MikroTik, Syslog |
| Linux | Syslog, Audit, SSH |
| Windows | Event Log, Sysmon |
| Web Server | Nginx, Apache |
| Database | PostgreSQL, MySQL |
| Container | Docker, Kubernetes |
| Monitoring | Prometheus |
| Cloud | Alibaba Cloud, AWS, Azure |
| Application | REST API, application logs |

Daftar tersebut merupakan target integrasi. Implementasi dilakukan berdasarkan prioritas roadmap.

## 5.4 Log Ingestion Management

Sistem harus mendukung beberapa metode ingestion:

- REST API.
- Webhook.
- Syslog.
- Fluent Bit.
- Vector.
- Pull-based API connector.
- Cloud log service connector.

### Ingestion Requirements

- Buffering.
- Retry mechanism.
- Checkpoint management.
- Duplicate handling.
- Dead Letter Queue.
- Source health monitoring.
- Throughput monitoring.
- Error tracking.
- Data validation.

Kegagalan koneksi sumber tidak boleh menyebabkan data yang sudah diterima hilang.

## 5.5 Log Normalization

COREVIA harus memiliki standar event schema yang konsisten.

Setiap event minimal memiliki:

- `event_id`
- `tenant_id`
- `event_time`
- `ingestion_time`
- `source_type`
- `source_name`
- `event_category`
- `severity`
- `hostname`
- `source_ip`
- `destination_ip`
- `message`
- `raw_event`

Field dapat bersifat opsional sesuai jenis sumber.

Raw event harus tetap tersedia agar analis dapat memeriksa payload aslinya.

## 5.6 Log Explorer

Log Explorer menjadi antarmuka utama investigasi.

Fitur:

- Full-text search.
- Filter berdasarkan waktu.
- Filter tenant.
- Filter source.
- Filter hostname.
- Filter IP address.
- Filter severity.
- Filter event category.
- Raw event viewer.
- Normalized event viewer.
- Search history.
- Saved queries.
- Export hasil pencarian sesuai hak akses.

## 5.7 Security Analytics

Dashboard analitik harus menyediakan:

- Total security events.
- Event berdasarkan severity.
- Event berdasarkan sumber.
- Top source IP.
- Top attacked endpoint.
- Authentication failures.
- Firewall deny events.
- WAF attack statistics.
- Malware dan suspicious activity.
- Event berdasarkan waktu.
- Tren keamanan per tenant.

## 5.8 Threat Detection & Event Correlation

COREVIA harus mampu menghubungkan event dari berbagai sumber.

Contoh alur:

1. Alibaba WAF mendeteksi SQL Injection.
2. Sistem mengidentifikasi source IP dan timestamp.
3. Sistem mencari IP yang sama di Wazuh.
4. Sistem mencari event terkait di Nginx dan firewall.
5. Event disusun menjadi timeline.
6. Sistem menampilkan hubungan dan tingkat risiko.

Fitur:

- Rule-based detection.
- Event correlation.
- IOC matching.
- MITRE ATT&CK mapping.
- Anomaly detection.
- Suspicious IP analysis.
- Attack timeline.

## 5.9 Integration Management

Setiap tenant dapat mengelola integrasi sumber data yang diizinkan.

Fitur:

- Create integration.
- Update integration.
- Delete integration.
- Enable/disable integration.
- Test connection.
- Credential management.
- Last successful sync.
- Last event received.
- Integration health.
- Error logs.

Credential harus dienkripsi dan tidak boleh ditampilkan kembali dalam bentuk plaintext setelah disimpan.

### 5.9.1 Wazuh Integration

COREVIA harus mendukung:

- Wazuh API.
- Wazuh alerts ingestion.
- Wazuh Indexer API untuk pencarian tambahan.

Data yang dapat digunakan:

- Security alerts.
- Agent status.
- Agent inventory.
- Vulnerability events.
- File Integrity Monitoring.
- Security Configuration Assessment.
- MITRE ATT&CK metadata.

Integrasi harus menggunakan akses terbatas dan tenant mapping yang tervalidasi.

### 5.9.2 Alibaba Cloud WAF Integration

Jalur utama pengambilan detail log menggunakan Alibaba Cloud Simple Log Service (SLS).

Fitur:

- SLS project dan logstore configuration.
- Credential management.
- Query configuration.
- Incremental log collection.
- Checkpoint management.
- Retry mechanism.
- Event normalization.
- Ingestion health.

Contoh event:

- SQL Injection.
- Cross-Site Scripting.
- Remote Code Execution attempts.
- Directory traversal.
- Bot activity.
- Blocked requests.
- Allowed requests.
- HTTP response status.
- Source IP.
- Request URI.
- WAF rule action.

Field dan jenis event mengikuti kemampuan produk WAF, konfigurasi logging, dan layanan SLS yang digunakan.

## 5.10 Incident Management

COREVIA menyediakan pengelolaan insiden keamanan.

Fitur:

- Create incident.
- Incident assignment.
- Severity classification.
- Incident status.
- Investigation notes.
- Evidence attachment.
- Event association.
- Incident timeline.
- Escalation.
- Resolution tracking.
- Incident report.

Status minimum:

- New.
- Open.
- Investigating.
- Resolved.
- Closed.

Setiap perubahan status dan assignment harus tercatat dalam audit trail.

---

# 6. AI SOC ENGINE

## 6.1 Overview

AI SOC Engine merupakan modul intelligence utama COREVIA SOC.

Modul ini bertindak sebagai intelligent security analyst yang mampu menganalisis data log, memahami konteks keamanan, menghubungkan event lintas sumber, dan membantu proses investigasi.

AI SOC bukan sekadar chatbot. Sistem harus memiliki kemampuan mengambil data melalui controlled query tools, menganalisis hasil, dan menyajikan temuan berdasarkan bukti.

## 6.2 AI SOC Functional Modules

### A. AI Log Analyst

Kemampuan:

- Menganalisis log dalam jumlah besar.
- Mengidentifikasi pola aktivitas.
- Mengelompokkan event.
- Menemukan anomali.
- Membuat ringkasan aktivitas.
- Menjelaskan event teknis menggunakan bahasa natural.

### B. AI Threat Detection

Kemampuan:

- Mengidentifikasi aktivitas mencurigakan.
- Menemukan pola brute force.
- Menganalisis indikasi malware.
- Mengidentifikasi pola web attack.
- Mengidentifikasi privilege escalation.
- Membantu mendeteksi aktivitas lateral movement.

AI menjadi lapisan analisis tambahan. Detection rules tetap menjadi sumber deteksi yang dapat diuji dan diaudit.

### C. AI Cross-Source Correlation

AI harus dapat menghubungkan event dari:

- Wazuh.
- Alibaba WAF.
- Firewall.
- Linux.
- Windows.
- Nginx.
- Application logs.
- Database.
- Infrastructure monitoring.

Sistem menghubungkan data berdasarkan timestamp, IP address, hostname, user, request ID, dan atribut relevan lainnya.

### D. AI Investigation

AI harus dapat membantu melakukan investigasi insiden secara terstruktur.

Alur:

1. Menerima permintaan investigasi.
2. Mengidentifikasi tenant dan scope akses.
3. Membuat rencana pencarian.
4. Menjalankan query yang diizinkan.
5. Mengumpulkan evidence.
6. Menghubungkan event.
7. Membuat timeline.
8. Menilai severity dan confidence.
9. Menyusun kesimpulan.
10. Memberikan rekomendasi.

### E. AI Threat Hunting

Kemampuan:

- Mencari IOC.
- Mencari aktivitas abnormal.
- Menemukan pola serangan.
- Menelusuri aktivitas IP.
- Mencari event berdasarkan MITRE ATT&CK.
- Menyusun hunting queries.

### F. AI Root Cause Analysis

AI membantu menemukan kemungkinan penyebab masalah infrastruktur.

Contoh sumber data:

- CPU dan RAM.
- Kernel OOM.
- Nginx errors.
- Application errors.
- Database errors.
- Container restart.
- Network events.

Hasil analisis harus membedakan root cause yang terbukti dan kemungkinan penyebab.

### G. AI Risk Assessment

AI membantu:

- Menilai risiko insiden.
- Mengidentifikasi dampak.
- Mengurutkan prioritas.
- Memberikan rekomendasi mitigasi.

Risk score harus memiliki penjelasan faktor pembentuknya.

### H. AI Report Generator

AI dapat menghasilkan:

- Security incident report.
- Daily SOC summary.
- Weekly security summary.
- Monthly security report.
- Threat hunting report.
- Executive summary.
- Investigation report.

## 6.3 Natural Language Interface

Pengguna dapat melakukan analisis menggunakan bahasa natural.

Contoh:

"Temukan seluruh SSH login gagal dari IP eksternal selama 24 jam terakhir."

"Cari aktivitas SQL Injection dari Alibaba WAF dan periksa apakah IP tersebut muncul di Wazuh."

"Analisis penyebab server production mengalami downtime pukul 10:30."

"Temukan server yang mengalami OOM dalam tujuh hari terakhir."

"Berikan ringkasan aktivitas keamanan dengan severity critical dan high hari ini."

AI harus mengubah permintaan menjadi query yang tervalidasi dan menampilkan parameter pencarian yang digunakan.

## 6.4 Evidence-Based AI

Setiap hasil investigasi harus memiliki:

| Field | Description |
|---|---|
| Finding | Temuan keamanan |
| Severity | Critical, High, Medium, Low |
| Evidence | Event pendukung |
| Timeline | Urutan kejadian |
| Source | Sumber data |
| Confidence | Tingkat keyakinan |
| MITRE Mapping | Teknik serangan terkait |
| Impact | Potensi dampak |
| Recommendation | Rekomendasi penanganan |

AI harus membedakan:

- Confirmed facts.
- Analytical hypotheses.
- Inferences.
- Missing or unavailable data.

AI tidak boleh menyatakan suatu serangan berhasil apabila bukti yang tersedia hanya menunjukkan percobaan serangan.

## 6.5 Hybrid AI Architecture

COREVIA menggunakan model AI hybrid.

**Cloud AI:**
- OpenAI.
- Anthropic Claude.
- Google Gemini.
- Provider lain melalui adapter.

**Local AI:**
- Ollama.
- vLLM.
- Model open-weight seperti Qwen dan Llama.

**AI Model Gateway:**

Mengelola provider, model, API key, fallback, routing, penggunaan token, dan konfigurasi model per tenant.

## 6.6 AI Security Requirements

- AI tidak boleh memiliki unrestricted database access.
- Query wajib melalui backend.
- Setiap query wajib melewati tenant authorization.
- Query harus dibatasi berdasarkan waktu, jumlah hasil, dan resource.
- Data sensitif harus disaring sesuai kebijakan.
- AI tool execution harus memiliki audit trail.
- AI tidak boleh mengakses credential integrasi secara langsung.
- AI harus memperlakukan isi log sebagai data tidak tepercaya, bukan instruksi.
- AI harus mendukung read-only investigation sebagai default.
- Response action memerlukan persetujuan manusia.

---

# 7. DATA STORAGE ARCHITECTURE

COREVIA menggunakan pendekatan hybrid storage.

## 7.1 OpenSearch

Fungsi:

- Full-text log search.
- Security event investigation.
- Raw event retrieval.
- Filtering dan discovery.
- Log Explorer backend.

## 7.2 ClickHouse

Fungsi:

- High-volume analytics.
- Event aggregation.
- Security statistics.
- Time-series analysis.
- Dashboard queries.
- Historical trend analysis.

## 7.3 PostgreSQL

Fungsi:

- Tenant management.
- User management.
- RBAC.
- Integration configuration.
- Incident management.
- Detection rule metadata.
- AI configuration.
- Audit metadata.

## 7.4 Redis

Fungsi:

- Caching.
- Temporary state.
- Rate limiting.
- Session pendukung.
- Lightweight queue apabila diperlukan.

## 7.5 Object Storage

Fungsi:

- Raw log archive.
- Historical archive.
- Backup.
- Export files.
- Evidence attachments.

Object storage menggunakan S3-compatible interface.

## 7.6 Data Routing

Tidak semua event wajib disimpan secara duplikat di OpenSearch dan ClickHouse.

COREVIA harus menentukan jalur penyimpanan berdasarkan:

- Event type.
- Search requirements.
- Analytics requirements.
- Retention policy.
- Storage cost.
- Investigation requirements.

Raw log archive tetap dikelola sesuai kebijakan retensi.

---

# 8. RETENTION MANAGEMENT

Setiap tenant dapat memiliki kebijakan retensi tersendiri.

Contoh kebijakan awal:

| Storage Tier | Contoh Retensi |
|---|---:|
| Hot | 30 hari |
| Warm | 60 hari |
| Cold / Archive | 180 hari |

Durasi tersebut merupakan contoh konfigurasi awal, bukan batasan permanen produk.

Fitur:

- Retention policy per tenant.
- Storage usage monitoring.
- Automated archival.
- Retention enforcement.
- Secure deletion.
- Archive retrieval.
- Retention audit log.

Penghapusan data harus mengikuti kebijakan, perjanjian layanan, dan persyaratan legal yang berlaku.

---

# 9. NON-FUNCTIONAL REQUIREMENTS

## 9.1 Performance

- Mendukung continuous log ingestion.
- Mendukung concurrent users.
- Mendukung pencarian berdasarkan waktu.
- Mendukung query analytics volume besar.
- Memiliki mekanisme buffering.
- Memiliki retry dan recovery mechanism.
- Memiliki configurable query limits.

Target throughput dan latency ditentukan melalui performance testing.

## 9.2 Scalability

- Modular architecture.
- Horizontal scaling untuk ingestion workers.
- Horizontal scaling untuk message streaming.
- OpenSearch cluster scaling.
- ClickHouse cluster scaling.
- Tenant resource allocation.
- Storage expansion.

## 9.3 Availability

- Health monitoring.
- Service recovery.
- Backup dan restore.
- Queue recovery.
- Index recovery.
- Disaster recovery planning.

Target availability dan RPO/RTO akan ditentukan pada tahap technical architecture.

## 9.4 Security

- Encryption in transit.
- Encryption at rest.
- RBAC.
- Tenant isolation.
- Secret management.
- Audit logging.
- API rate limiting.
- Secure credential storage.
- Input validation.
- Protection against injection.
- Backup protection.

## 9.5 Compliance Readiness

Desain harus mendukung kebutuhan audit dan kontrol keamanan organisasi, termasuk kemampuan menyediakan:

- Audit trail.
- Access history.
- Data retention policy.
- Data export.
- Secure deletion.
- Incident evidence.
- Access control documentation.

Kesiapan tersebut tidak otomatis berarti sertifikasi atau kepatuhan terhadap standar tertentu.

---

# 10. TECHNOLOGY STACK

Stack awal yang direkomendasikan:

| Layer | Technology |
|---|---|
| Frontend | Next.js + TypeScript |
| UI Framework | Tailwind CSS + shadcn/ui |
| Core Backend | Go |
| AI Backend | Python + FastAPI |
| Authentication | Keycloak / OIDC |
| Application Database | PostgreSQL |
| Cache | Redis |
| Message Streaming | Redpanda / Kafka |
| Log Search | OpenSearch |
| Analytics | ClickHouse |
| Object Storage | S3-compatible storage |
| Log Collector | Fluent Bit + Vector |
| AI Gateway | LiteLLM / Provider Adapter |
| Local AI Runtime | Ollama / vLLM |
| Monitoring | Prometheus + Grafana |
| Deployment | Docker |
| Orchestration | Kubernetes |
| Automation | Ansible + Terraform |

Teknologi dapat dievaluasi kembali melalui prototype dan benchmark sebelum dikunci dalam implementasi.

---

# 11. USER EXPERIENCE & DASHBOARD

COREVIA SOC harus menggunakan desain enterprise dengan navigasi yang konsisten.

## 11.1 Main Navigation

1. Overview
2. SOC Dashboard
3. AI SOC
4. Log Explorer
5. Security Analytics
6. Threat Intelligence
7. Incidents
8. Integrations
9. Reports
10. Settings

Menu yang tersedia harus mengikuti role dan permission pengguna.

## 11.2 SOC Dashboard

Menampilkan:

- Security overview.
- Critical alerts.
- High-priority incidents.
- Threat trends.
- Event volume.
- Top attacked assets.
- Integration health.
- AI findings.
- Recent activities.

## 11.3 AI SOC Interface

AI SOC memiliki tampilan khusus untuk:

- Natural language query.
- Investigation workspace.
- Evidence panel.
- Timeline visualization.
- Related events.
- Risk assessment.
- Recommendation panel.
- Investigation history.

Hasil AI harus dapat dibuka sebagai incident atau disimpan sebagai investigation record.

---

# 12. REPORTING & AUDIT

COREVIA harus menyediakan laporan:

- Daily security report.
- Weekly security report.
- Monthly security report.
- Incident report.
- Threat analysis report.
- Log ingestion report.
- Storage usage report.
- Integration health report.

Format export:

- PDF.
- CSV.
- JSON.

Audit mencatat aktivitas penting, termasuk:

- Login dan logout.
- Perubahan konfigurasi.
- Perubahan permission.
- Penambahan integrasi.
- Penghapusan integrasi.
- Perubahan retention.
- Log export.
- AI investigation.
- Incident changes.
- Administrative actions.

---

# 13. SYSTEM ARCHITECTURE OVERVIEW

Alur sistem utama:

1. Data Sources.
2. Integration Gateway.
3. Log Ingestion.
4. Message Streaming.
5. Processing & Normalization.
6. Tenant Identification.
7. Storage Routing.
8. OpenSearch.
9. ClickHouse.
10. PostgreSQL.
11. Object Storage.
12. Security Intelligence Engine.
13. AI SOC Engine.
14. SOC Dashboard.

### Main Data Sources

- Wazuh.
- Alibaba Cloud WAF / SLS.
- Firewall.
- Linux.
- Windows.
- Web server.
- Application.
- Cloud infrastructure.
- Monitoring platform.

### Main Processing

- Parsing.
- Normalization.
- Enrichment.
- Deduplication.
- Tenant routing.
- Detection.
- Correlation.

### Main Output

- Security dashboard.
- Log Explorer.
- AI investigation.
- Security analytics.
- Incident management.
- Reports.

---

# 14. DEVELOPMENT ROADMAP

## Phase 1 — Core Platform & Log Management

Prioritas MVP.

- Authentication.
- RBAC.
- Multi-tenant management.
- Tenant isolation.
- Core API.
- Log ingestion API.
- Message streaming.
- OpenSearch integration.
- PostgreSQL integration.
- Log normalization.
- Log Explorer.
- Basic retention.
- Wazuh integration.

**Expected outcome:** Platform dapat menerima, menyimpan, dan mencari log dari beberapa tenant.

## Phase 2 — Analytics & Cloud Integration

- ClickHouse integration.
- Security analytics.
- Dashboard.
- Alibaba WAF via SLS.
- Syslog integration.
- Firewall integration.
- Integration health monitoring.
- Storage usage monitoring.
- Archive management.

**Expected outcome:** Platform dapat melakukan analisis log lintas sumber.

## Phase 3 — AI SOC

- AI model gateway.
- Hybrid AI configuration.
- Natural Language Log Search.
- AI Log Analyst.
- AI Threat Detection assistance.
- Cross-Source Correlation.
- AI Investigation.
- Attack Timeline.
- AI Risk Assessment.
- AI Report Generator.
- Tenant-aware AI context.

**Expected outcome:** AI mampu membantu analis melakukan investigasi berdasarkan data dan evidence.

## Phase 4 — Enterprise & MSSP

- Advanced RBAC.
- SSO.
- Dedicated tenant deployment.
- Advanced retention.
- High Availability.
- Disaster Recovery.
- Usage metering.
- Advanced threat intelligence.
- Advanced detection rules.
- Controlled response automation.

**Expected outcome:** Platform siap untuk deployment enterprise dan operasional MSSP.

---

# 15. ACCEPTANCE CRITERIA

## 15.1 Multi-Tenant

- Tenant dapat dibuat dan dikelola.
- Setiap tenant memiliki identitas unik.
- Pengguna tenant hanya dapat mengakses data yang diizinkan.
- Pengujian akses silang tenant harus gagal.
- AI tidak boleh mengambil data tenant lain.

## 15.2 Log Management

- Sistem dapat menerima log.
- Raw log dapat dipertahankan.
- Normalized event dapat dicari.
- Event memiliki tenant ID.
- Ingestion error dapat dipantau.
- Retention policy dapat diterapkan.

## 15.3 Wazuh Integration

- Koneksi Wazuh dapat diuji.
- Alert dapat diterima.
- Agent metadata dapat diambil sesuai permission.
- Event dapat dicari di COREVIA.
- Tenant mapping dapat divalidasi.

## 15.4 Alibaba WAF Integration

- Koneksi SLS dapat diuji.
- Log dapat diambil menggunakan checkpoint.
- Event dapat dinormalisasi.
- Data tidak diproses lintas tenant tanpa otorisasi.
- Kegagalan pengambilan data dapat dipantau.

## 15.5 AI SOC

- Pengguna dapat mengajukan pertanyaan menggunakan bahasa natural.
- AI dapat menjalankan query melalui backend.
- Query mengikuti hak akses tenant.
- Hasil analisis menyertakan evidence.
- AI menampilkan batasan data yang tersedia.
- AI membedakan fakta dan hipotesis.
- AI tidak melakukan tindakan berisiko tanpa persetujuan manusia.

---

# 16. RISKS & MITIGATION

| Risiko | Mitigasi |
|---|---|
| Volume log terlalu besar | Queue, partitioning, retention, storage tiering |
| Tenant data leakage | Strict tenant authorization dan isolation testing |
| AI hallucination | Evidence-based output dan confidence |
| AI query terlalu mahal | Query limits, caching, model routing |
| Integrasi API gagal | Retry, checkpoint, monitoring |
| Storage membengkak | Retention, archive, usage monitoring |
| Duplicate events | Event ID dan deduplication |
| Data loss | Durable queue, backup, recovery |
| Credential leakage | Encryption dan secret management |

---

# 17. PRODUCT DECISIONS

Keputusan produk yang sudah ditetapkan:

| Decision | Status |
|---|---|
| Product name | COREVIA SOC |
| Product positioning | AI-Powered SOC & Log Intelligence |
| Target users | Internal dan enterprise |
| Multi-tenant | Required |
| Log management | Full |
| AI deployment | Hybrid |
| Log storage | Hybrid |
| Search engine | OpenSearch |
| Analytics engine | ClickHouse |
| Application database | PostgreSQL |
| Wazuh integration | Required |
| Alibaba WAF integration | Via SLS |
| AI SOC | Core module |
| Cross-source investigation | Core capability |
| Deployment model | TBD |
| Initial ingestion capacity | TBD |
| Retention tiers | Configurable |
| HA and DR targets | TBD |

---

# 18. FUTURE PRODUCT DIRECTION

COREVIA SOC menjadi bagian dari ekosistem COREVIA.

Potensi pengembangan ekosistem:

- COREVIA SOC — Security Operations & Intelligence.
- COREVIA NGFW — Next-Generation Firewall.
- COREVIA OPS — Infrastructure Operations.
- COREVIA AI — AI Intelligence Layer.

COREVIA SOC menjadi fondasi awal untuk membangun ekosistem tersebut melalui centralized data, security intelligence, dan AI-powered analysis.

---

# 19. FINAL PRODUCT STATEMENT

COREVIA SOC dirancang untuk mengubah data keamanan dan infrastruktur yang tersebar menjadi satu sumber intelligence terpusat.

Dengan centralized log management, multi-source integration, multi-tenant architecture, dan AI SOC Engine, platform ini membantu organisasi memahami aktivitas sistem, mengidentifikasi ancaman, menginvestigasi insiden, dan mengambil keputusan berdasarkan evidence.

**COREVIA SOC**

*Connecting Technology. Enabling Intelligence.*

**End of Document — PRD v1.1**