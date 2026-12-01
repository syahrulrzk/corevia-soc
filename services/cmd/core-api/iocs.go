package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/iocmatch"
)

// Threat intelligence: IOC per tenant (migrasi 015). Izin dan audit di PostgreSQL; pencocokan ke event di sini.

const (
	iocMatchEvents = 25
)

var (
	iocTypes  = map[string]bool{"": true, "ip": true, "domain": true, "hash": true, "url": true}
	iocExpiry = map[int]bool{0: true, 7: true, 30: true, 90: true, 365: true}
)

// normalizeIOC: lihat iocmatch.Normalize (dipakai bersama worker).
func normalizeIOC(typ, raw string) (string, string, bool) { return iocmatch.Normalize(typ, raw) }

type ioc struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Value       string     `json:"value"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	Enabled     bool       `json:"enabled"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Expired     bool       `json:"expired"`
	CreatedBy   *string    `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *server) listIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	list := []ioc{}
	var writable bool
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id, i.type, i.value, i.severity, i.description, i.enabled, i.expires_at,
			coalesce(i.expires_at <= now(), false), app_display_name(i.created_by), i.created_at FROM iocs i WHERE i.tenant_id = app_tenant_id() ORDER BY i.created_at DESC, i.value`)
		if err != nil {
			return err
		}
		if list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ioc]); err != nil {
			return err
		}
		writable, err = canWrite(ctx, tx)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"iocs": list, "can_write": writable, "limit": 5000})
}

func (s *server) addIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	var in struct {
		Items []struct {
			Type        string `json:"type"`
			Value       string `json:"value"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
		} `json:"items"`
		ExpiresDays int `json:"expires_days"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || len(in.Items) == 0 || len(in.Items) > 1000 || !iocExpiry[in.ExpiresDays] {
		fail(w, errInvalid)
		return
	}
	type item struct {
		Type        string `json:"type"`
		Value       string `json:"value"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	}
	valid := make([]item, 0, len(in.Items))
	seen := map[string]bool{}
	invalidValues := []string{}
	invalidCount := 0
	for _, it := range in.Items {
		it.Description = strings.TrimSpace(it.Description)
		if !iocTypes[it.Type] || (it.Severity != "" && !severities[it.Severity]) || utf8.RuneCountInString(it.Description) > 500 || !utf8.ValidString(it.Description) {
			fail(w, errInvalid)
			return
		}
		typ, value, ok := normalizeIOC(it.Type, it.Value)
		if !ok {
			invalidCount++
			if len(invalidValues) < 20 {
				v := it.Value
				if len(v) > 100 {
					v = v[:100]
				}
				invalidValues = append(invalidValues, strings.ToValidUTF8(v, ""))
			}
			continue
		}
		if seen[typ+"|"+value] {
			continue
		}
		seen[typ+"|"+value] = true
		sev := it.Severity
		if sev == "" {
			sev = "high"
		}
		valid = append(valid, item{typ, value, sev, it.Description})
	}
	if len(valid) == 0 {
		reply(w, http.StatusBadRequest, map[string]any{"error": "invalid", "invalid": invalidValues, "invalid_count": invalidCount})
		return
	}
	var expires *time.Time
	if in.ExpiresDays > 0 {
		t := time.Now().Add(time.Duration(in.ExpiresDays) * 24 * time.Hour)
		expires = &t
	}
	payload, _ := json.Marshal(valid)
	var added int
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		return pgError(tx.QueryRow(ctx, "SELECT app_add_iocs($1, $2)", payload, expires).Scan(&added))
	})
	if err != nil {
		fail(w, err)
		return
	}
	// duplicates: sudah ada di tenant atau berulang dalam kiriman ini.
	reply(w, http.StatusOK, map[string]any{"added": added, "duplicates": len(in.Items) - invalidCount - added,
		"invalid": invalidValues, "invalid_count": invalidCount})
}

func (s *server) setIOCEnabled(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Enabled bool `json:"enabled"`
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
		_, err := tx.Exec(r.Context(), "SELECT app_set_ioc_enabled($1, $2)", id, in.Enabled)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) deleteIOC(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_ioc($1)", id)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// matchIOCs: IOC aktif (belum kedaluwarsa) dicocokkan ke event tenant pada rentang waktu.
func (s *server) matchIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	rng := r.URL.Query().Get("range")
	if _, ok := ranges[rng]; !ok || rng == "1h" {
		fail(w, errInvalid)
		return
	}
	tenantID := r.PathValue("tenant")
	var list []iocmatch.IOC
	err := s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, type, value FROM iocs WHERE tenant_id = app_tenant_id() AND enabled
			AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a iocmatch.IOC
			if err := rows.Scan(&a.ID, &a.Type, &a.Value); err != nil {
				return err
			}
			list = append(list, a)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	now := time.Now()
	search := func(ctx context.Context, body map[string]any) ([]byte, error) { return s.osRaw(ctx, tenantID, body) }
	res, err := iocmatch.Run(ctx, search, list, now.Add(-ranges[rng]), now, iocMatchEvents)
	if err != nil {
		log.Printf("ioc match: %v", err)
		reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
		return
	}
	reply(w, http.StatusOK, map[string]any{"range": rng, "checked": len(list), "matches": res.Matches, "events": res.Events,
		"matched_events": res.Total, "approximate": len(list) > iocmatch.Batch})
}
