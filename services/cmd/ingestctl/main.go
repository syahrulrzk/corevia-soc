// ingestctl membuat integrasi (alat admin, memakai role owner).
//
//	push : mencetak API key baru (sekali tampil).
//	pull : -pull-url diisi; password Wazuh dibaca dari env WAZUH_PASSWORD, disimpan terenkripsi.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/config"
	"corevia/services/internal/event"
	"corevia/services/internal/secret"
)

func main() {
	tenant := flag.String("tenant", "", "slug tenant")
	name := flag.String("name", "", "nama integrasi")
	kind := flag.String("type", "generic", "generic | wazuh (push)")
	pullURL := flag.String("pull-url", "", "Wazuh Indexer, mis. https://10.0.0.5:9200 (mode pull)")
	pullUser := flag.String("pull-user", "", "user Wazuh Indexer (read-only)")
	pullIndex := flag.String("pull-index", "wazuh-alerts-*", "pola index alert")
	pullCA := flag.String("pull-ca", "", "file CA PEM indexer (kosong: CA sistem)")
	pullInsecure := flag.Bool("pull-insecure", false, "lewati verifikasi TLS (dev; worker juga butuh WAZUH_ALLOW_INSECURE=1)")
	pullInterval := flag.Int("pull-interval", 60, "detik antar tarikan (15-3600)")
	mapping := flag.String("mapping", "all", "all | group | ids: agent mana yang milik tenant ini")
	agentGroup := flag.String("agent-group", "", "grup Wazuh (mapping group; butuh -api-url)")
	agentIDs := flag.String("agent-ids", "", "daftar id agent dipisah koma (mapping ids), mis. 001,002")
	apiURL := flag.String("api-url", "", "Wazuh server API, mis. https://10.0.0.5:55000 (password: env WAZUH_API_PASSWORD)")
	apiUser := flag.String("api-user", "", "user Wazuh API (read-only)")
	flag.Parse()
	if *tenant == "" || *name == "" {
		log.Fatal("wajib: -tenant dan -name")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, config.Must("OWNER_DATABASE_URL"))
	if err != nil {
		log.Fatal("gagal terhubung ke database")
	}
	defer db.Close(ctx)

	if *pullURL != "" {
		pull(ctx, db, *tenant, *name, *pullURL, *pullUser, *pullIndex, *pullCA, *pullInsecure, *pullInterval,
			mappingOpts{*mapping, *agentGroup, *agentIDs, *apiURL, *apiUser})
		return
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		log.Fatal(err)
	}
	key := "cvk_" + hex.EncodeToString(raw)
	// Menjalankan ulang dengan nama yang sama merotasi key.
	tag, err := db.Exec(ctx, `INSERT INTO integrations (tenant_id, name, source_type, key_hash)
		SELECT id, $2, $3, $4 FROM tenants WHERE slug = $1
		ON CONFLICT (tenant_id, name) DO UPDATE SET key_hash = excluded.key_hash, source_type = excluded.source_type, enabled = true`,
		*tenant, *name, *kind, event.KeyHash(config.Must("INGEST_KEY_PEPPER"), key))
	if err != nil || tag.RowsAffected() != 1 {
		log.Fatalf("gagal membuat integrasi (tenant ada?): %v", err)
	}
	fmt.Println(key) // ditampilkan sekali saja
}

type mappingOpts struct{ mode, group, ids, apiURL, apiUser string }

func checkURL(flagName, raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		log.Fatalf("%s harus http(s)://host:port tanpa path atau kredensial", flagName)
	}
	if u.Scheme == "http" {
		log.Printf("PERINGATAN: %s memakai http tanpa TLS, kredensial terkirim polos. Hanya untuk development.", flagName)
	}
}

var agentID = regexp.MustCompile(`^[0-9]{3,8}$`)

func pull(ctx context.Context, db *pgx.Conn, tenant, name, rawURL, user, index, caFile string, insecure bool, interval int, m mappingOpts) {
	checkURL("-pull-url", rawURL)
	var ids []string
	switch m.mode {
	case "all":
	case "group":
		if m.group == "" || m.apiURL == "" {
			log.Fatal("mapping group butuh -agent-group dan -api-url")
		}
	case "ids":
		for _, id := range strings.Split(m.ids, ",") {
			if id = strings.TrimSpace(id); id != "" {
				if !agentID.MatchString(id) {
					log.Fatalf("id agent tidak valid: %q", id)
				}
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			log.Fatal("mapping ids butuh -agent-ids")
		}
	default:
		log.Fatal("-mapping harus all, group, atau ids")
	}
	apiPassword := os.Getenv("WAZUH_API_PASSWORD")
	if m.apiURL != "" {
		checkURL("-api-url", m.apiURL)
		if m.apiUser == "" || apiPassword == "" {
			log.Fatal("-api-url butuh -api-user dan env WAZUH_API_PASSWORD")
		}
	}
	password := os.Getenv("WAZUH_PASSWORD")
	if user == "" || password == "" {
		log.Fatal("wajib: -pull-user dan env WAZUH_PASSWORD")
	}
	var ca *string
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatalf("baca CA: %v", err)
		}
		s := string(b)
		ca = &s
	}
	box, err := secret.New(config.Must("INTEGRATION_SECRET_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var id, tenantID string
		// Integrasi pull tidak punya API key. Konfigurasi ulang mempertahankan checkpoint.
		if err := tx.QueryRow(ctx, `INSERT INTO integrations (tenant_id, name, source_type, key_hash)
			SELECT id, $2, 'wazuh', NULL FROM tenants WHERE slug = $1
			ON CONFLICT (tenant_id, name) DO UPDATE SET source_type = 'wazuh', key_hash = NULL, enabled = true
			RETURNING id, tenant_id`, tenant, name).Scan(&id, &tenantID); err != nil {
			return fmt.Errorf("tenant %q tidak ada? %w", tenant, err)
		}
		enc, err := box.Seal([]byte(password), id)
		if err != nil {
			return err
		}
		var apiURL, apiUser *string
		var apiEnc []byte
		if m.apiURL != "" {
			a, u := strings.TrimSuffix(m.apiURL, "/"), m.apiUser
			apiURL, apiUser = &a, &u
			// Context berbeda dari password indexer supaya ciphertext tidak bisa ditukar.
			if apiEnc, err = box.Seal([]byte(apiPassword), id+":api"); err != nil {
				return err
			}
		}
		var group *string
		if m.mode == "group" {
			group = &m.group
		}
		if ids == nil {
			ids = []string{}
		}
		_, err = tx.Exec(ctx, `INSERT INTO wazuh_pull_sources (integration_id, tenant_id, url, username, password_enc, index_pattern, ca_pem, insecure_tls, interval_seconds,
			  mapping, agent_group, agent_ids, api_url, api_username, api_password_enc)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
			ON CONFLICT (integration_id) DO UPDATE SET url = excluded.url, username = excluded.username, password_enc = excluded.password_enc,
			  index_pattern = excluded.index_pattern, ca_pem = excluded.ca_pem, insecure_tls = excluded.insecure_tls,
			  interval_seconds = excluded.interval_seconds, last_error = NULL, mapping = excluded.mapping, agent_group = excluded.agent_group,
			  agent_ids = excluded.agent_ids, agent_ids_resolved_at = NULL, api_url = excluded.api_url, api_username = excluded.api_username,
			  api_password_enc = excluded.api_password_enc`,
			id, tenantID, strings.TrimSuffix(rawURL, "/"), user, enc, index, ca, insecure, interval,
			m.mode, group, ids, apiURL, apiUser, apiEnc)
		if err == nil {
			fmt.Printf("integrasi pull %s siap (id %s)\n", name, id)
		}
		return err
	})
	if err != nil {
		log.Fatalf("gagal: %v", err)
	}
}
