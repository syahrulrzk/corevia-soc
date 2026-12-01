package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type integrationView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	SourceType string     `json:"source_type"`
	Enabled    bool       `json:"enabled"`
	CreatedAt  time.Time  `json:"created_at"`
	LastDataAt *time.Time `json:"last_data_at"`
	Pull       *pullView  `json:"pull"`
}

// Hanya kolom status. Kredensial tidak pernah keluar dari database ke role aplikasi.
type pullView struct {
	URL             string          `json:"url"`
	IndexPattern    string          `json:"index_pattern"`
	PulledTotal     int64           `json:"pulled_total"`
	LastSuccessAt   *time.Time      `json:"last_success_at"`
	LastError       *string         `json:"last_error"`
	Failing         bool            `json:"failing"`
	Mapping         string          `json:"mapping"`
	AgentGroup      *string         `json:"agent_group"`
	AgentCount      int             `json:"mapped_agents"`
	Conflicts       int             `json:"mapping_conflicts"`
	APIConfigured   bool            `json:"api_configured"`
	AgentsSyncedAt  *time.Time      `json:"agents_synced_at"`
	AgentsError     *string         `json:"agents_error"`
	TestRequestedAt *time.Time      `json:"test_requested_at"`
	TestAt          *time.Time      `json:"test_at"`
	TestResult      json.RawMessage `json:"test_result"`
	LiveFrom        *time.Time      `json:"live_from"`
	BackfillDays    int             `json:"backfill_days"`
	BackfillAt      *time.Time      `json:"backfill_position"`
	BackfillDone    bool            `json:"backfill_done"`
}

func (s *server) listIntegrations(w http.ResponseWriter, r *http.Request, u user) {
	tenantID := r.PathValue("tenant")
	list := []integrationView{}
	var canManage bool
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		ctx := r.Context()
		rows, err := tx.Query(ctx, `SELECT i.id, i.name, i.source_type, i.enabled, i.created_at,
			  p.integration_id IS NOT NULL, coalesce(p.url, ''), coalesce(p.index_pattern, ''), coalesce(p.pulled_total, 0),
			  p.last_success_at, p.last_error, coalesce(p.last_error_at > coalesce(p.last_success_at, '-infinity'), false),
			  coalesce(p.mapping, ''), p.agent_group, coalesce(cardinality(p.agent_ids), 0),
			  CASE WHEN p.integration_id IS NULL THEN 0 ELSE app_wazuh_mapping_conflict_count(p.integration_id) END,
			  p.api_url IS NOT NULL, p.agents_synced_at, p.agents_error, p.test_requested_at, p.test_at, p.test_result,
			  p.live_from, coalesce(p.backfill_days, 0), p.backfill_position, coalesce(p.backfill_done, false)
			FROM integrations i LEFT JOIN wazuh_pull_sources p ON p.integration_id = i.id
			WHERE i.tenant_id = app_tenant_id() ORDER BY i.name`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var x integrationView
			var isPull bool
			var p pullView
			if err := rows.Scan(&x.ID, &x.Name, &x.SourceType, &x.Enabled, &x.CreatedAt,
				&isPull, &p.URL, &p.IndexPattern, &p.PulledTotal, &p.LastSuccessAt, &p.LastError, &p.Failing,
				&p.Mapping, &p.AgentGroup, &p.AgentCount, &p.Conflicts, &p.APIConfigured, &p.AgentsSyncedAt, &p.AgentsError,
				&p.TestRequestedAt, &p.TestAt, &p.TestResult, &p.LiveFrom, &p.BackfillDays, &p.BackfillAt, &p.BackfillDone); err != nil {
				rows.Close()
				return err
			}
			if isPull {
				x.Pull = &p
			}
			list = append(list, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Sama dengan izin app_wazuh_request_test (petunjuk UI; database tetap memutuskan).
		return tx.QueryRow(ctx, `SELECT app_is_platform_admin() OR EXISTS (SELECT 1 FROM memberships
			WHERE tenant_id = app_tenant_id() AND user_id = app_user_id() AND role IN ('tenant_admin', 'security_engineer'))`).Scan(&canManage)
	})
	if err != nil {
		fail(w, err)
		return
	}
	// Data terakhir per integrasi dari OpenSearch. Gagal baca tidak menggagalkan halaman.
	if last, err := s.lastData(r, tenantID); err == nil {
		for i := range list {
			list[i].LastDataAt = last[list[i].ID]
		}
	}
	reply(w, http.StatusOK, map[string]any{"integrations": list, "can_manage": canManage})
}

func (s *server) lastData(r *http.Request, tenantID string) (map[string]*time.Time, error) {
	raw, err := s.osRaw(r.Context(), tenantID, map[string]any{"size": 0,
		"query": map[string]any{"bool": map[string]any{"filter": []any{}}},
		"aggs": map[string]any{"src": map[string]any{"terms": map[string]any{"field": "integration_id", "size": 500},
			"aggs": map[string]any{"last": map[string]any{"max": map[string]string{"field": "ingestion_time"}}}}}})
	if err != nil {
		return nil, err
	}
	var out struct {
		Aggregations struct {
			Src struct {
				Buckets []struct {
					Key  string `json:"key"`
					Last struct {
						Value *float64 `json:"value"`
					} `json:"last"`
				} `json:"buckets"`
			} `json:"src"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	m := map[string]*time.Time{}
	for _, b := range out.Aggregations.Src.Buckets {
		if b.Last.Value != nil {
			t := time.UnixMilli(int64(*b.Last.Value)).UTC()
			m[b.Key] = &t
		}
	}
	return m, nil
}

func (s *server) testIntegration(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_wazuh_request_test($1)", id)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusAccepted, map[string]bool{"queued": true})
}

type agentView struct {
	IntegrationID string     `json:"integration_id"`
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	IP            *string    `json:"ip"`
	Status        string     `json:"status"`
	OSName        *string    `json:"os_name"`
	OSVersion     *string    `json:"os_version"`
	Version       *string    `json:"version"`
	Groups        []string   `json:"groups"`
	LastKeepAlive *time.Time `json:"last_keepalive"`
	SyncedAt      time.Time  `json:"synced_at"`
}

func (s *server) listAgents(w http.ResponseWriter, r *http.Request, u user) {
	agents := []agentView{}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT integration_id, agent_id, name, ip, status, os_name, os_version, version, groups, last_keepalive, synced_at
			FROM wazuh_agents WHERE tenant_id = app_tenant_id() ORDER BY status <> 'active', name LIMIT 2000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a agentView
			if err := rows.Scan(&a.IntegrationID, &a.ID, &a.Name, &a.IP, &a.Status, &a.OSName, &a.OSVersion, &a.Version, &a.Groups, &a.LastKeepAlive, &a.SyncedAt); err != nil {
				return err
			}
			agents = append(agents, a)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"agents": agents})
}
