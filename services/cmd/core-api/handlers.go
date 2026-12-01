package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/querytext"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type tenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role"` // peran di tenant; "platform_admin" bila akses lewat Platform Admin
	// Petunjuk UI saja (sama dengan app_can_write); izin sebenarnya tetap dicek database saat menulis.
	CanWrite bool `json:"can_write"`
}

func (s *server) me(w http.ResponseWriter, r *http.Request, u user) {
	tenants := []tenant{}
	err := s.tx(r.Context(), u.ID, "", "", func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT t.id, t.name, t.slug,
			coalesce((SELECT m.role FROM memberships m WHERE m.tenant_id = t.id AND m.user_id = app_user_id()), 'platform_admin'),
			app_is_platform_admin() OR EXISTS (SELECT 1 FROM memberships m WHERE m.tenant_id = t.id AND m.user_id = app_user_id()
			  AND m.role IN ('tenant_admin', 'soc_analyst', 'security_engineer'))
			FROM tenants t ORDER BY t.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t tenant
			if err := rows.Scan(&t.ID, &t.Name, &t.Slug, &t.Role, &t.CanWrite); err != nil {
				return err
			}
			tenants = append(tenants, t)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"user": u, "tenants": tenants})
}

func (s *server) sources(w http.ResponseWriter, r *http.Request, u user) {
	names := []string{}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT name FROM integrations WHERE tenant_id = app_tenant_id() ORDER BY name")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return err
			}
			names = append(names, n)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"sources": names})
}

// Filter Log Explorer. Aturan sama dengan parseFilters di web (lib/filters.ts).
type filters struct {
	Range    string `json:"range"`
	Severity string `json:"severity"`
	Page     int    `json:"page"`
	Q        string `json:"q"`
	Source   string `json:"source"`
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Category string `json:"category"`
	Tactic   string `json:"tactic"`
}

const (
	pageSize = 50
	maxPage  = 200 // 10.000 hasil, batas jendela OpenSearch
)

var ranges = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}
var severities = map[string]bool{"": true, "critical": true, "high": true, "medium": true, "low": true}

func (f *filters) validate() error {
	if _, ok := ranges[f.Range]; !ok || !severities[f.Severity] || f.Page < 1 || f.Page > maxPage {
		return errInvalid
	}
	for _, v := range []*string{&f.Q, &f.Source, &f.Host, &f.IP, &f.Category, &f.Tactic} {
		*v = strings.TrimSpace(*v)
		if !utf8.ValidString(*v) || utf8.RuneCountInString(*v) > 200 {
			return errInvalid
		}
	}
	if f.IP != "" && net.ParseIP(f.IP) == nil {
		return apiError{http.StatusBadRequest, "invalid_ip"}
	}
	return nil
}

func (f filters) query(now time.Time) map[string]any {
	filter := []any{map[string]any{"range": map[string]any{"event_time": map[string]any{
		"gte": now.Add(-ranges[f.Range]).UnixMilli(), "lte": now.UnixMilli()}}}}
	for field, v := range map[string]string{"severity": f.Severity, "source_name": f.Source, "hostname": f.Host,
		"source_ip": f.IP, "event_category": f.Category, "mitre_tactic": f.Tactic} {
		if v != "" {
			filter = append(filter, map[string]any{"term": map[string]string{field: v}})
		}
	}
	if f.Q != "" {
		// Operator terbatas: tanpa wildcard, regex, fuzzy, atau nama field.
		filter = append(filter, map[string]any{"simple_query_string": map[string]any{"query": querytext.Simple(f.Q),
			"fields": []string{"message", "raw_event"}, "default_operator": "and", "flags": "AND|OR|NOT|PHRASE|PRECEDENCE"}})
	}
	return map[string]any{"from": (f.Page - 1) * pageSize, "size": pageSize, "timeout": "5s", "track_total_hits": true,
		"sort": []any{map[string]string{"event_time": "desc"}}, "query": map[string]any{"bool": map[string]any{"filter": filter}}}
}

func (s *server) searchEvents(w http.ResponseWriter, r *http.Request, u user) {
	var f filters
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		fail(w, errInvalid)
		return
	}
	if err := f.validate(); err != nil {
		fail(w, err)
		return
	}
	tenantID := r.PathValue("tenant")
	// Akses dicek dan pencarian dicatat (audit log.search) sebelum OpenSearch disentuh.
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		detail, _ := json.Marshal(f)
		_, err := tx.Exec(r.Context(), "INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (app_tenant_id(), $1, 'log.search', $2)", u.ID, detail)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	result, err := s.osSearch(r.Context(), tenantID, f.query(time.Now()))
	if err != nil {
		reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
		return
	}
	reply(w, http.StatusOK, result)
}

// osRaw: tenantID sudah lolos tenantTx. Filter tenant_id tetap ditambahkan sebagai lapis kedua,
// dan hanya index milik tenant itu yang dibaca.
func (s *server) osRaw(ctx context.Context, tenantID string, body map[string]any) ([]byte, error) {
	if !uuidPattern.MatchString(tenantID) {
		return nil, errNotFound
	}
	q := body["query"].(map[string]any)["bool"].(map[string]any)
	q["filter"] = append(q["filter"].([]any), map[string]any{"term": map[string]string{"tenant_id": tenantID}})
	payload, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST",
		s.search+"/events-"+tenantID+"-*/_search?ignore_unavailable=true&allow_no_indices=true", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, res.Body)
		return nil, fmt.Errorf("opensearch status %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 32<<20))
}

func (s *server) osSearch(ctx context.Context, tenantID string, body map[string]any) (map[string]any, error) {
	raw, err := s.osRaw(ctx, tenantID, body)
	if err != nil {
		return nil, err
	}
	var out struct {
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
			Hits []struct {
				Source json.RawMessage `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	events := make([]json.RawMessage, 0, len(out.Hits.Hits))
	for _, h := range out.Hits.Hits {
		events = append(events, h.Source)
	}
	return map[string]any{"total": out.Hits.Total.Value, "events": events}, nil
}
