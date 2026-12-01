package main

import (
	"context"
	"encoding/json"
	"log"
	"strconv"
	"time"

	"corevia/services/internal/wazuhapi"
	"corevia/services/internal/wazuhpull"
)

// Sinkron agent dari Wazuh API dan tes koneksi. Keduanya butuh kredensial, jadi dijalankan worker.

const agentSyncEvery = 5 * time.Minute

type wazuhSource struct {
	pullSource
	apiURL, apiUser string
	apiPassword     string
	agentGroup      string
	agentsSyncedAt  *time.Time
	testRequested   *time.Time
	testAt          *time.Time
}

func (s wazuhSource) hasAPI() bool { return s.apiURL != "" }

func (p *puller) wazuhSources(ctx context.Context) ([]wazuhSource, error) {
	rows, err := p.db.Query(ctx, `SELECT integration_id::text, tenant_id::text, name, url, username, password_enc, index_pattern,
		coalesce(ca_pem, ''), insecure_tls, mapping, coalesce(agent_group, ''), agent_ids,
		coalesce(api_url, ''), coalesce(api_username, ''), api_password_enc, agents_synced_at, test_requested_at, test_at
		FROM app_wazuh_sources()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wazuhSource
	for rows.Next() {
		var s wazuhSource
		var enc, apiEnc []byte
		if err := rows.Scan(&s.integrationID, &s.tenantID, &s.name, &s.src.URL, &s.src.Username, &enc, &s.src.IndexPattern,
			&s.src.CAPEM, &s.src.Insecure, &s.mapping, &s.agentGroup, &s.agentIDs,
			&s.apiURL, &s.apiUser, &apiEnc, &s.agentsSyncedAt, &s.testRequested, &s.testAt); err != nil {
			return nil, err
		}
		if pw, err := p.box.Open(enc, s.integrationID); err == nil {
			s.src.Password = string(pw)
		}
		if s.hasAPI() {
			if pw, err := p.box.Open(apiEnc, s.integrationID+":api"); err == nil {
				s.apiPassword = string(pw)
			}
		}
		if s.src.Insecure && !p.allowInsecure {
			s.src.Insecure = false
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *puller) apiClient(s wazuhSource) (*wazuhapi.Client, error) {
	return wazuhapi.New(wazuhapi.Config{URL: s.apiURL, Username: s.apiUser, Password: s.apiPassword, CAPEM: s.src.CAPEM, Insecure: s.src.Insecure})
}

// syncAgents menyimpan agent milik tenant ini saja (sesuai mapping), dan me-resolve id untuk mapping group.
func (p *puller) syncAgents(ctx context.Context, s wazuhSource) error {
	c, err := p.apiClient(s)
	if err != nil {
		return err
	}
	if err := c.Authenticate(ctx); err != nil {
		return err
	}
	group := ""
	if s.mapping == "group" {
		group = s.agentGroup
	}
	agents, err := c.Agents(ctx, group)
	if err != nil {
		return err
	}
	var resolved []string
	keep := agents[:0]
	allowed := map[string]bool{}
	for _, id := range s.agentIDs {
		allowed[id] = true
	}
	for _, a := range agents {
		if s.mapping == "ids" && !allowed[a.ID] {
			continue // agent di luar mapping bukan milik tenant ini
		}
		keep = append(keep, a)
		resolved = append(resolved, a.ID)
	}
	if s.mapping != "group" {
		resolved = nil // hanya mapping group yang id-nya berasal dari API
	} else if resolved == nil {
		resolved = []string{}
	}
	payload, _ := json.Marshal(keep)
	_, err = p.db.Exec(ctx, "SELECT app_wazuh_store_agents($1, $2, $3)", s.integrationID, payload, resolved)
	if err == nil {
		log.Printf("wazuh agent %s: %d agent", s.name, len(keep))
	}
	return err
}

type check struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// test menguji indexer, Wazuh API, dan mapping. Hasilnya disimpan untuk ditampilkan di UI.
func (p *puller) test(ctx context.Context, s wazuhSource) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	result := map[string]any{}

	agents, mapErr := s.agentFilter()
	if mapErr != nil {
		result["mapping"] = check{false, mapErr.Error()}
	} else if agents == nil {
		result["mapping"] = check{true, "semua agent pada indexer ini milik tenant ini"}
	} else {
		result["mapping"] = check{true, fmtCount(len(agents), "agent dipetakan ke tenant ini")}
	}

	if c, err := wazuhpull.NewClient(s.src); err != nil {
		result["indexer"] = check{false, err.Error()}
	} else if total, latest, err := c.Probe(ctx, s.src, agents); err != nil {
		result["indexer"] = check{false, err.Error()}
	} else {
		d := fmtCount(total, "alert cocok dengan mapping")
		if latest != nil {
			d += ", terbaru " + latest.Format(time.RFC3339)
		}
		result["indexer"] = check{true, d}
	}

	if s.hasAPI() {
		if s.mapping != "ids" || len(s.agentIDs) > 0 {
			if err := p.syncAgents(ctx, s); err != nil {
				result["api"] = check{false, err.Error()}
				p.agentsFailed(ctx, s, err)
			} else {
				result["api"] = check{true, "terhubung, daftar agent diperbarui"}
			}
		}
	}
	payload, _ := json.Marshal(result)
	if _, err := p.db.Exec(ctx, "SELECT app_wazuh_test_result($1, $2)", s.integrationID, payload); err != nil {
		log.Printf("wazuh test %s: simpan hasil: %v", s.name, err)
	}
	log.Printf("wazuh test %s: %s", s.name, payload)
}

func (p *puller) agentsFailed(ctx context.Context, s wazuhSource, err error) {
	log.Printf("wazuh agent %s: %v", s.name, err)
	if _, e := p.db.Exec(ctx, "SELECT app_wazuh_agents_failure($1, $2)", s.integrationID, err.Error()); e != nil {
		log.Printf("wazuh agent %s: catat gagal: %v", s.name, e)
	}
}

func fmtCount(n int, what string) string { return strconv.Itoa(n) + " " + what }

// metaLoop: tes koneksi yang diminta (dicek tiap 5 detik) dan sinkron agent berkala.
func (p *puller) metaLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		sources, err := p.wazuhSources(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("wazuh meta: %v", err)
			}
			continue
		}
		for _, s := range sources {
			if ctx.Err() != nil {
				return
			}
			if s.testRequested != nil && (s.testAt == nil || s.testRequested.After(*s.testAt)) {
				p.test(ctx, s)
				continue
			}
			if s.hasAPI() && (s.agentsSyncedAt == nil || time.Since(*s.agentsSyncedAt) > agentSyncEvery) {
				if err := p.syncAgents(ctx, s); err != nil {
					p.agentsFailed(ctx, s, err)
				}
			}
		}
	}
}
