package main

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Ubah/hapus tenant dan integrasi. Izin, konfirmasi, dan audit ditegakkan oleh fungsi PostgreSQL (migrasi 010).

func (s *server) updateTenant(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	tenantID := r.PathValue("tenant")
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_update_tenant($1, $2)", tenantID, strings.TrimSpace(in.Name))
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) deleteTenant(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	tenantID := r.PathValue("tenant")
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_tenant($1, $2)", tenantID, in.Confirm)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

type wazuhConfig struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	IndexerURL      string   `json:"indexer_url"`
	IndexerUsername string   `json:"indexer_username"`
	IndexPattern    string   `json:"index_pattern"`
	HasCA           bool     `json:"has_ca"`
	InsecureTLS     bool     `json:"insecure_tls"`
	IntervalSeconds int      `json:"interval_seconds"`
	Mapping         string   `json:"mapping"`
	AgentGroup      *string  `json:"agent_group"`
	AgentIDs        []string `json:"agent_ids"`
	APIURL          *string  `json:"api_url"`
	APIUsername     *string  `json:"api_username"`
	BackfillDays    int      `json:"backfill_days"`
}

// getWazuh: konfigurasi untuk form ubah. Password dan isi CA tidak pernah dikembalikan.
func (s *server) getWazuh(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	var c wazuhConfig
	var canManage bool
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `SELECT name, enabled, url, username, index_pattern, has_ca, insecure_tls, interval_seconds,
			mapping, agent_group, agent_ids, api_url, api_username FROM app_wazuh_config($1)`, id).
			Scan(&c.Name, &c.Enabled, &c.IndexerURL, &c.IndexerUsername, &c.IndexPattern, &c.HasCA, &c.InsecureTLS, &c.IntervalSeconds,
				&c.Mapping, &c.AgentGroup, &c.AgentIDs, &c.APIURL, &c.APIUsername)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(r.Context(), "SELECT backfill_days FROM wazuh_pull_sources WHERE integration_id = $1", id).Scan(&c.BackfillDays); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), "SELECT app_can_manage_integrations(app_tenant_id())").Scan(&canManage)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"config": c, "can_manage": canManage})
}

func (s *server) updateWazuh(w http.ResponseWriter, r *http.Request, u user) {
	if !s.needBox(w) {
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	var in wazuhInput
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := in.validate(false); err != nil {
		fail(w, err)
		return
	}
	enc, err := s.seal(in.IndexerPassword, id) // nil = password lama dipakai
	if err != nil {
		fail(w, err)
		return
	}
	var apiEnc []byte
	if in.APIMode == "set" {
		if apiEnc, err = s.seal(in.APIPassword, id+":api"); err != nil {
			fail(w, err)
			return
		}
	}
	var ca *string // NULL = tetap
	switch in.CAMode {
	case "set":
		ca = &in.CAPEM
	case "clear":
		empty := ""
		ca = &empty
	}
	err = s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT app_update_wazuh_integration($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			id, in.Name, in.IndexerURL, in.IndexerUsername, enc, in.IndexPattern, ca, in.InsecureTLS, in.IntervalSeconds,
			in.Mapping, in.AgentGroup, in.ids, in.APIMode, in.APIURL, in.APIUsername, apiEnc)
		if err != nil || in.BackfillDays == nil {
			return pgError(err)
		}
		_, err = tx.Exec(r.Context(), "SELECT app_set_wazuh_backfill($1, $2)", id, *in.BackfillDays)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) setIntegrationEnabled(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(w, r, &in); err != nil || in.Enabled == nil {
		fail(w, errInvalid)
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_set_integration_enabled($1, $2)", id, *in.Enabled)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) deleteIntegration(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_integration($1, $2)", id, in.Confirm)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
