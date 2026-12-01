package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/detect"
	"corevia/services/internal/notify"
)

// Deteksi otomatis, alert, dan channel notifikasi (migrasi 018). Worker menjalankan aturan; di sini
// pengelolaan dari UI. Izin dan audit di fungsi PostgreSQL.

var mitrePattern = regexp.MustCompile(`^(T[0-9]{4}(\.[0-9]{3})?|TA[0-9]{4})$`)

type ruleInput struct {
	ID          string         `json:"id"`
	Template    string         `json:"template"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Kind        string         `json:"kind"`
	Severity    string         `json:"severity"`
	Enabled     bool           `json:"enabled"`
	Filters     detect.Filters `json:"filters"`
	GroupBy     string         `json:"group_by"`
	Threshold   int            `json:"threshold"`
	Window      int            `json:"window_minutes"`
	Suppress    int            `json:"suppress_minutes"`
	MITRE       []string       `json:"mitre"`
}

// fromTemplate mengisi field kosong dari template (UI cukup mengirim {"template": "..."}).
func (in *ruleInput) fromTemplate() error {
	if in.Template == "" {
		return nil
	}
	for _, t := range detect.Templates {
		if t.ID == in.Template {
			if in.Name == "" {
				in.Name, in.Description, in.Kind, in.Severity, in.Filters = t.Name, t.Description, t.Kind, t.Severity, t.Filters
				in.GroupBy, in.Threshold, in.Window, in.Suppress, in.MITRE, in.Enabled = t.GroupBy, t.Threshold, t.Window, t.Suppress, t.MITRE, true
			}
			return nil
		}
	}
	return invalid("template")
}

func (in *ruleInput) validate() error {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	if n := utf8.RuneCountInString(in.Name); n < 3 || n > 120 {
		return invalid("name")
	}
	if utf8.RuneCountInString(in.Description) > 1000 {
		return invalid("description")
	}
	if in.Kind != "threshold" && in.Kind != "ioc" {
		return invalid("kind")
	}
	if detect.SeverityRank(in.Severity) < 0 {
		return invalid("severity")
	}
	if in.Kind == "ioc" {
		in.Filters, in.GroupBy, in.Threshold = detect.Filters{}, "", 1
	} else {
		if err := in.Filters.Validate(); err != nil {
			return invalid("filters")
		}
		if !detect.GroupBy[in.GroupBy] {
			return invalid("group_by")
		}
		if in.Filters == (detect.Filters{}) && in.GroupBy == "" {
			return invalid("filters") // aturan tanpa filter dan tanpa grup akan memicu untuk semua event
		}
	}
	if in.Threshold < 1 || in.Threshold > 100000 {
		return invalid("threshold")
	}
	if in.Window < 1 || in.Window > 1440 {
		return invalid("window_minutes")
	}
	if in.Suppress == 0 {
		in.Suppress = 60
	}
	if in.Suppress < 5 || in.Suppress > 10080 {
		return invalid("suppress_minutes")
	}
	if len(in.MITRE) > 10 {
		return invalid("mitre")
	}
	for i, m := range in.MITRE {
		in.MITRE[i] = strings.ToUpper(strings.TrimSpace(m))
		if !mitrePattern.MatchString(in.MITRE[i]) {
			return invalid("mitre")
		}
	}
	if in.MITRE == nil {
		in.MITRE = []string{}
	}
	return nil
}

func (in ruleInput) rule() detect.Rule {
	return detect.Rule{Name: in.Name, Kind: in.Kind, Severity: in.Severity, Filters: in.Filters, GroupBy: in.GroupBy,
		Threshold: in.Threshold, Window: time.Duration(in.Window) * time.Minute}
}

type ruleRow struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Kind        string         `json:"kind"`
	Severity    string         `json:"severity"`
	Enabled     bool           `json:"enabled"`
	Filters     detect.Filters `json:"filters"`
	GroupBy     *string        `json:"group_by"`
	Threshold   int            `json:"threshold"`
	Window      int            `json:"window_minutes"`
	Suppress    int            `json:"suppress_minutes"`
	MITRE       []string       `json:"mitre"`
	Template    *string        `json:"template"`
	LastRunAt   *time.Time     `json:"last_run_at"`
	LastError   *string        `json:"last_error"`
	OpenAlerts  int            `json:"open_alerts"`
}

type channelRow struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Target      string     `json:"target"`
	MinSeverity string     `json:"min_severity"`
	Enabled     bool       `json:"enabled"`
	LastSentAt  *time.Time `json:"last_sent_at"`
	LastError   *string    `json:"last_error"`
}

func (s *server) listDetections(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	rules, channels := []ruleRow{}, []channelRow{}
	var canManage bool
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.id, d.name, d.description, d.kind, d.severity, d.enabled, d.filters, d.group_by, d.threshold,
			d.window_minutes, d.suppress_minutes, d.mitre, d.template, d.last_run_at, d.last_error,
			(SELECT count(*) FROM alerts a WHERE a.rule_id = d.id AND a.status <> 'closed')::int
			FROM detection_rules d WHERE d.tenant_id = app_tenant_id() ORDER BY d.kind DESC, d.name`)
		if err != nil {
			return err
		}
		if rules, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ruleRow]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT id, name, kind, target, min_severity, enabled, last_sent_at, last_error
			FROM notification_channels WHERE tenant_id = app_tenant_id() ORDER BY name`)
		if err != nil {
			return err
		}
		if channels, err = pgx.CollectRows(rows, pgx.RowToStructByPos[channelRow]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT app_can_manage_integrations(app_tenant_id())").Scan(&canManage)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"rules": rules, "channels": channels, "templates": detect.Templates, "can_manage": canManage,
		"notify_ready": s.box != nil})
}

func (s *server) saveRule(w http.ResponseWriter, r *http.Request, u user) {
	var in ruleInput
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := in.fromTemplate(); err != nil {
		fail(w, err)
		return
	}
	if err := in.validate(); err != nil {
		fail(w, err)
		return
	}
	var id *string
	if in.ID != "" {
		if !uuidPattern.MatchString(in.ID) {
			fail(w, errNotFound)
			return
		}
		id = &in.ID
	}
	var tmpl *string
	if in.Template != "" {
		tmpl = &in.Template
	}
	var group *string
	if in.GroupBy != "" {
		group = &in.GroupBy
	}
	filters, _ := json.Marshal(in.Filters)
	var out string
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		return pgError(tx.QueryRow(r.Context(), "SELECT app_save_rule($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
			id, in.Name, in.Description, in.Kind, in.Severity, in.Enabled, filters, group, in.Threshold, in.Window, in.Suppress, in.MITRE, tmpl).Scan(&out))
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]string{"id": out})
}

func (s *server) deleteRule(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_rule($1)", id)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// testRule: jalankan aturan (belum disimpan) pada data saat ini; tidak membuat alert.
func (s *server) testRule(w http.ResponseWriter, r *http.Request, u user) {
	var in ruleInput
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := in.fromTemplate(); err != nil {
		fail(w, err)
		return
	}
	if err := in.validate(); err != nil {
		fail(w, err)
		return
	}
	tenantID := r.PathValue("tenant")
	var iocs []detect.IOCEntry
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), "SELECT app_can_manage_integrations(app_tenant_id())").Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errForbidden
		}
		if in.Kind != "ioc" {
			return nil
		}
		rows, err := tx.Query(r.Context(), `SELECT id, type, value, severity FROM iocs WHERE tenant_id = app_tenant_id() AND enabled
			AND (expires_at IS NULL OR expires_at > now()) LIMIT 5000`)
		if err != nil {
			return err
		}
		iocs, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (detect.IOCEntry, error) {
			var e detect.IOCEntry
			err := row.Scan(&e.ID, &e.Type, &e.Value, &e.Severity)
			return e, err
		})
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	search := func(ctx context.Context, body map[string]any) ([]byte, error) { return s.osRaw(ctx, tenantID, body) }
	source := func(context.Context) ([]detect.IOCEntry, error) { return iocs, nil }
	findings, err := detect.Evaluate(r.Context(), search, source, in.rule(), time.Now())
	if err != nil {
		log.Printf("uji aturan: %v", err)
		reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
		return
	}
	if len(findings) > 20 {
		findings = findings[:20]
	}
	out := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		out = append(out, map[string]any{"group": f.Group, "severity": f.Severity, "title": f.Title, "count": f.Count, "first_seen": f.FirstSeen, "last_seen": f.LastSeen})
	}
	reply(w, http.StatusOK, map[string]any{"findings": out})
}

type alertRow struct {
	ID         string    `json:"id"`
	RuleID     *string   `json:"rule_id"`
	RuleName   string    `json:"rule_name"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	Group      string    `json:"group_value"`
	Status     string    `json:"status"`
	EventCount int       `json:"event_count"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	EventIDs   []string  `json:"event_ids"`
	IncidentID *string   `json:"incident_id"`
	IncidentNo *int      `json:"incident_number"`
	HandledBy  *string   `json:"handled_by"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (s *server) listAlerts(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "active"
	}
	if status != "active" && status != "open" && status != "acknowledged" && status != "closed" && status != "all" {
		fail(w, errInvalid)
		return
	}
	alerts := []alertRow{}
	var writable bool
	counts := map[string]int{}
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id, a.rule_id, a.rule_name, a.severity, a.title, a.group_value, a.status, a.event_count, a.first_seen,
			a.last_seen, a.event_ids, a.incident_id, i.number, app_display_name(a.handled_by), a.updated_at
			FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
			WHERE a.tenant_id = app_tenant_id() AND ($1 = 'all' OR a.status = $1 OR ($1 = 'active' AND a.status <> 'closed'))
			ORDER BY a.last_seen DESC LIMIT 300`, status)
		if err != nil {
			return err
		}
		if alerts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (alertRow, error) {
			var a alertRow
			err := row.Scan(&a.ID, &a.RuleID, &a.RuleName, &a.Severity, &a.Title, &a.Group, &a.Status, &a.EventCount, &a.FirstSeen,
				&a.LastSeen, &a.EventIDs, &a.IncidentID, &a.IncidentNo, &a.HandledBy, &a.UpdatedAt)
			return a, err
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT status || ':' || severity, count(*)::int FROM alerts WHERE tenant_id = app_tenant_id()
			AND (status <> 'closed' OR updated_at > now() - interval '1 day') GROUP BY 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			counts[k] = n
		}
		if err := rows.Err(); err != nil {
			return err
		}
		writable, err = canWrite(ctx, tx)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"alerts": alerts, "counts": counts, "can_write": writable})
}

func (s *server) setAlertStatus(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Status string `json:"status"`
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
		_, err := tx.Exec(r.Context(), "SELECT app_set_alert_status($1, $2)", id, in.Status)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// alertIncident: buat insiden dari alert, tautkan event-nya (yang masih ada di index tenant), lalu tandai alert.
func (s *server) alertIncident(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	ctx := r.Context()
	tenantID := r.PathValue("tenant")
	var a alertRow
	err := s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT title, severity, rule_name, group_value, event_count, first_seen, last_seen, event_ids, incident_id
			FROM alerts WHERE id = $1 AND tenant_id = app_tenant_id()`, id).
			Scan(&a.Title, &a.Severity, &a.RuleName, &a.Group, &a.EventCount, &a.FirstSeen, &a.LastSeen, &a.EventIDs, &a.IncidentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	if a.IncidentID != nil {
		reply(w, http.StatusConflict, map[string]string{"error": "conflict", "incident_id": *a.IncidentID})
		return
	}
	// Event dicek ulang terhadap index tenant (event yang sudah terhapus retensi dilewati).
	var eventIDs []string
	if len(a.EventIDs) > 0 {
		evs, err := s.events(ctx, tenantID, a.EventIDs)
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
			return
		}
		for _, e := range evs {
			var x struct {
				EventID string `json:"event_id"`
			}
			if json.Unmarshal(e, &x) == nil && x.EventID != "" {
				eventIDs = append(eventIDs, x.EventID)
			}
		}
	}
	loc, _ := time.LoadLocation("Asia/Jakarta")
	title := a.Title
	if utf8.RuneCountInString(title) > 200 {
		title = string([]rune(title)[:200])
	}
	desc := fmt.Sprintf("Dibuat dari alert deteksi otomatis.\nAturan: %s\nGrup: %s\nJumlah event: %d\nPertama: %s WIB\nTerakhir: %s WIB",
		a.RuleName, a.Group, a.EventCount, a.FirstSeen.In(loc).Format("2006-01-02 15:04"), a.LastSeen.In(loc).Format("2006-01-02 15:04"))
	var incID string
	var number int
	err = s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO incidents (tenant_id, title, description, severity, created_by) VALUES (app_tenant_id(), $1, $2, $3, $4) RETURNING id, number",
			title, desc, a.Severity, u.ID).Scan(&incID, &number); err != nil {
			return pgError(err)
		}
		for _, e := range eventIDs {
			if _, err := tx.Exec(ctx, "INSERT INTO incident_events (incident_id, tenant_id, event_id, added_by) VALUES ($1, app_tenant_id(), $2, $3)", incID, e, u.ID); err != nil {
				return pgError(err)
			}
		}
		if err := audit(ctx, tx, u.ID, "incident.create", map[string]any{"incident_id": incID, "number": number, "severity": a.Severity, "alert_id": id, "events": len(eventIDs)}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "SELECT app_link_alert_incident($1, $2)", id, incID)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]any{"id": incID, "number": number})
}

type channelInput struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	Secret      string `json:"secret"`
	MinSeverity string `json:"min_severity"`
	Enabled     bool   `json:"enabled"`
}

func (s *server) saveChannel(w http.ResponseWriter, r *http.Request, u user) {
	if !s.needBox(w) {
		return
	}
	var in channelInput
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	in.Name, in.Target, in.Secret = strings.TrimSpace(in.Name), strings.TrimSpace(in.Target), strings.TrimSpace(in.Secret)
	if n := utf8.RuneCountInString(in.Name); n < 2 || n > 100 {
		fail(w, invalid("name"))
		return
	}
	if detect.SeverityRank(in.MinSeverity) < 0 {
		fail(w, invalid("min_severity"))
		return
	}
	create := in.ID == ""
	if create {
		in.ID = newUUID()
	} else if !uuidPattern.MatchString(in.ID) {
		fail(w, errNotFound)
		return
	}
	switch in.Kind {
	case "webhook":
		t, err := notify.CheckWebhook(in.Target)
		if err != nil || len(in.Secret) > 200 {
			fail(w, invalid("target"))
			return
		}
		in.Target = t
	case "telegram":
		if err := notify.CheckTelegram(in.Target, in.Secret); err != nil || (create && in.Secret == "") {
			fail(w, invalid("target"))
			return
		}
	default:
		fail(w, invalid("kind"))
		return
	}
	var enc []byte
	if in.Secret != "" {
		var err error
		if enc, err = s.box.Seal([]byte(in.Secret), "notify:"+in.ID); err != nil {
			fail(w, err)
			return
		}
	}
	keep := !create && in.Secret == ""
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		var id string
		return pgError(tx.QueryRow(r.Context(), "SELECT app_save_channel($1, $2, $3, $4, $5, $6, $7, $8, $9)",
			in.ID, create, in.Name, in.Kind, in.Target, enc, keep, in.MinSeverity, in.Enabled).Scan(&id))
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]string{"id": in.ID})
}

func (s *server) deleteChannel(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_channel($1)", id)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// testChannel mengirim notifikasi uji agar admin bisa memastikan webhook/bot Telegram benar.
func (s *server) testChannel(w http.ResponseWriter, r *http.Request, u user) {
	if !s.needBox(w) {
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	var kind, target, tenantName string
	var enc []byte
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), "SELECT kind, target, secret_enc, (SELECT name FROM tenants WHERE id = app_tenant_id()) FROM app_channel_secret($1)", id).
			Scan(&kind, &target, &enc, &tenantName)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	var sec []byte
	if enc != nil {
		if sec, err = s.box.Open(enc, "notify:"+id); err != nil {
			fail(w, err)
			return
		}
	}
	now := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err = notify.Send(ctx, kind, target, sec, notify.Alert{ID: "test", Tenant: tenantName, Rule: "Uji notifikasi", Severity: "low",
		Title: "Notifikasi COREVIA SOC berfungsi", EventCount: 0, FirstSeen: now, LastSeen: now, Test: true})
	if err != nil {
		reply(w, http.StatusBadGateway, map[string]string{"error": "notify_failed", "message": err.Error()})
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
