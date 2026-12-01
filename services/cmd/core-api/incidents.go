package main

// Incident management (migrasi 004). Izin ditegakkan PostgreSQL: RLS, app_can_write(), incidents_guard.
// Di sini: validasi input, pemetaan error, audit, dan cek event di OpenSearch milik tenant yang sama.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var eventPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	statuses     = map[string]bool{"new": true, "open": true, "investigating": true, "resolved": true, "closed": true}
	errForbidden = apiError{http.StatusForbidden, "forbidden"}
)

type incident struct {
	ID          string    `json:"id"`
	Number      int       `json:"number"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	AssigneeID  *string   `json:"assignee_id"`
	Assignee    *string   `json:"assignee"`
	CreatedBy   *string   `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// app_display_name: RLS users menyembunyikan Platform Admin dari anggota tenant (migrasi 007).
const incidentSelect = `SELECT i.id, i.number, i.title, i.description, i.severity, i.status, i.assignee_id,
  app_display_name(i.assignee_id), app_display_name(i.created_by), i.created_at, i.updated_at
  FROM incidents i`

func scanIncident(row pgx.Row) (incident, error) {
	var x incident
	err := row.Scan(&x.ID, &x.Number, &x.Title, &x.Description, &x.Severity, &x.Status, &x.AssigneeID,
		&x.Assignee, &x.CreatedBy, &x.CreatedAt, &x.UpdatedAt)
	return x, err
}

// pgError memetakan penolakan database ke respons API; error lain diteruskan apa adanya.
func pgError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "42501":
			return errForbidden
		case "23514", "22P02", "23503", "23502":
			return errInvalid
		case "23505":
			return apiError{http.StatusConflict, "conflict"}
		case "22023": // konfirmasi (slug/nama) tidak cocok
			return apiError{http.StatusBadRequest, "confirm_mismatch"}
		case "P0002":
			return errNotFound
		case "54000": // batas jumlah (mis. IOC per tenant)
			return apiError{http.StatusConflict, "limit"}
		}
	}
	return err
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return errInvalid
	}
	return nil
}

func audit(ctx context.Context, tx pgx.Tx, userID, action string, detail any) error {
	b, _ := json.Marshal(detail)
	_, err := tx.Exec(ctx, "INSERT INTO audit_log (tenant_id, actor_user_id, action, detail) VALUES (app_tenant_id(), $1, $2, $3)", userID, action, b)
	return err
}

func canWrite(ctx context.Context, tx pgx.Tx) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, "SELECT app_can_write()").Scan(&ok)
	return ok, err
}

func (s *server) listIncidents(w http.ResponseWriter, r *http.Request, u user) {
	list := []incident{}
	var writable bool
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), incidentSelect+" WHERE i.tenant_id = app_tenant_id() ORDER BY i.updated_at DESC LIMIT 500")
		if err != nil {
			return err
		}
		for rows.Next() {
			x, err := scanIncident(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		writable, err = canWrite(r.Context(), tx)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"incidents": list, "can_write": writable})
}

func (s *server) createIncident(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		EventID     string `json:"event_id"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	n := utf8.RuneCountInString(in.Title)
	if n < 3 || n > 200 || utf8.RuneCountInString(in.Description) > 5000 || !severities[in.Severity] || in.Severity == "" ||
		(in.EventID != "" && !eventPattern.MatchString(in.EventID)) {
		fail(w, errInvalid)
		return
	}
	tenantID := r.PathValue("tenant")
	// Event wajib benar-benar ada di index tenant ini. Akses tenant dicek dulu.
	if in.EventID != "" {
		if err := s.tenantTx(r.Context(), u, tenantID, func(pgx.Tx) error { return nil }); err != nil {
			fail(w, err)
			return
		}
		events, err := s.events(r.Context(), tenantID, []string{in.EventID})
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
			return
		}
		if len(events) == 0 {
			fail(w, errNotFound)
			return
		}
	}
	var id string
	var number int
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(),
			"INSERT INTO incidents (tenant_id, title, description, severity, created_by) VALUES (app_tenant_id(), $1, $2, $3, $4) RETURNING id, number",
			in.Title, in.Description, in.Severity, u.ID).Scan(&id, &number); err != nil {
			return pgError(err)
		}
		if in.EventID != "" {
			if _, err := tx.Exec(r.Context(), "INSERT INTO incident_events (incident_id, tenant_id, event_id, added_by) VALUES ($1, app_tenant_id(), $2, $3)",
				id, in.EventID, u.ID); err != nil {
				return pgError(err)
			}
		}
		detail := map[string]any{"incident_id": id, "number": number, "severity": in.Severity}
		if in.EventID != "" {
			detail["event_id"] = in.EventID
		}
		return audit(r.Context(), tx, u.ID, "incident.create", detail)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]any{"id": id, "number": number})
}

type note struct {
	ID        int64     `json:"id"`
	Body      string    `json:"body"`
	Author    *string   `json:"author"`
	CreatedAt time.Time `json:"created_at"`
}

type historyItem struct {
	ID       int64           `json:"id"`
	At       time.Time       `json:"at"`
	Action   string          `json:"action"`
	Detail   json.RawMessage `json:"detail"`
	Username *string         `json:"username"`
}

type member struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

func (s *server) getIncident(w http.ResponseWriter, r *http.Request, u user) {
	tenantID, id := r.PathValue("tenant"), r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	var (
		inc      incident
		writable bool
		users    = []member{}
		eventIDs []string
		notes    = []note{}
		history  = []historyItem{}
	)
	err := s.tenantTx(r.Context(), u, tenantID, func(tx pgx.Tx) error {
		ctx := r.Context()
		var err error
		if inc, err = scanIncident(tx.QueryRow(ctx, incidentSelect+" WHERE i.tenant_id = app_tenant_id() AND i.id = $1", id)); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound
			}
			return err
		}
		if writable, err = canWrite(ctx, tx); err != nil {
			return err
		}
		// Satu koneksi menjalankan satu query pada satu waktu; query dijalankan berurutan.
		rows, err := tx.Query(ctx, "SELECT id, username FROM app_assignable_users()")
		if err != nil {
			return err
		}
		for rows.Next() {
			var m member
			if err := rows.Scan(&m.ID, &m.Username); err != nil {
				rows.Close()
				return err
			}
			users = append(users, m)
		}
		rows.Close()
		if rows, err = tx.Query(ctx, "SELECT event_id FROM incident_events WHERE tenant_id = app_tenant_id() AND incident_id = $1 ORDER BY added_at", id); err != nil {
			return err
		}
		for rows.Next() {
			var e string
			if err := rows.Scan(&e); err != nil {
				rows.Close()
				return err
			}
			eventIDs = append(eventIDs, e)
		}
		rows.Close()
		if rows, err = tx.Query(ctx, `SELECT n.id, n.body, app_display_name(n.author_id), n.created_at FROM incident_notes n
			WHERE n.tenant_id = app_tenant_id() AND n.incident_id = $1 ORDER BY n.created_at`, id); err != nil {
			return err
		}
		for rows.Next() {
			var n note
			if err := rows.Scan(&n.ID, &n.Body, &n.Author, &n.CreatedAt); err != nil {
				rows.Close()
				return err
			}
			notes = append(notes, n)
		}
		rows.Close()
		if rows, err = tx.Query(ctx, `SELECT a.id, a.at, a.action, a.detail, app_display_name(a.actor_user_id) FROM audit_log a
			WHERE a.tenant_id = app_tenant_id() AND a.action LIKE 'incident.%' AND a.detail->>'incident_id' = $1::text ORDER BY a.id`, id); err != nil {
			return err
		}
		for rows.Next() {
			var h historyItem
			if err := rows.Scan(&h.ID, &h.At, &h.Action, &h.Detail, &h.Username); err != nil {
				rows.Close()
				return err
			}
			history = append(history, h)
		}
		rows.Close()
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	events := []json.RawMessage{}
	searchFailed := false
	if len(eventIDs) > 0 {
		if found, err := s.events(r.Context(), tenantID, eventIDs); err != nil {
			searchFailed = true // insiden tetap ditampilkan tanpa event
		} else {
			events = found
		}
	}
	reply(w, http.StatusOK, map[string]any{"incident": inc, "can_write": writable, "assignable_users": users,
		"event_ids": eventIDs, "events": events, "events_unavailable": searchFailed, "notes": notes, "history": history})
}

func (s *server) updateIncident(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Status     string  `json:"status"`
		Severity   string  `json:"severity"`
		AssigneeID *string `json:"assignee_id"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	id := r.PathValue("id")
	if in.AssigneeID != nil && *in.AssigneeID == "" {
		in.AssigneeID = nil
	}
	if !uuidPattern.MatchString(id) || !statuses[in.Status] || !severities[in.Severity] || in.Severity == "" ||
		(in.AssigneeID != nil && !uuidPattern.MatchString(*in.AssigneeID)) {
		fail(w, errInvalid)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		ctx := r.Context()
		// Viewer tidak punya hak UPDATE, sehingga RLS menyembunyikan baris dari FOR UPDATE; jawab 403, bukan 404.
		if ok, err := canWrite(ctx, tx); err != nil || !ok {
			if err != nil {
				return err
			}
			return errForbidden
		}
		var status, severity string
		var assignee *string
		// FOR UPDATE: riwayat perubahan konsisten walau dua orang menyimpan bersamaan.
		err := tx.QueryRow(ctx, "SELECT status, severity, assignee_id::text FROM incidents WHERE tenant_id = app_tenant_id() AND id = $1 FOR UPDATE", id).
			Scan(&status, &severity, &assignee)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return pgError(err)
		}
		changes := map[string][2]*string{}
		if status != in.Status {
			changes["status"] = [2]*string{&status, &in.Status}
		}
		if severity != in.Severity {
			changes["severity"] = [2]*string{&severity, &in.Severity}
		}
		if (assignee == nil) != (in.AssigneeID == nil) || (assignee != nil && *assignee != *in.AssigneeID) {
			changes["assignee"] = [2]*string{assignee, in.AssigneeID}
		}
		if len(changes) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, "UPDATE incidents SET status = $2, severity = $3, assignee_id = $4 WHERE tenant_id = app_tenant_id() AND id = $1",
			id, in.Status, in.Severity, in.AssigneeID)
		if err != nil {
			return pgError(err)
		}
		if tag.RowsAffected() != 1 {
			return errForbidden // viewer: RLS menyaring baris yang boleh diubah
		}
		return audit(ctx, tx, u.ID, "incident.update", map[string]any{"incident_id": id, "changes": changes})
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) addNote(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Body string `json:"body"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	id := r.PathValue("id")
	if n := utf8.RuneCountInString(in.Body); !uuidPattern.MatchString(id) || n < 1 || n > 5000 {
		fail(w, errInvalid)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), "INSERT INTO incident_notes (incident_id, tenant_id, author_id, body) VALUES ($1, app_tenant_id(), $2, $3)",
			id, u.ID, in.Body); err != nil {
			return pgError(err)
		}
		return audit(r.Context(), tx, u.ID, "incident.note", map[string]string{"incident_id": id})
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]bool{"ok": true})
}

// getEvent: satu event milik tenant (prefill form insiden dari Log Explorer).
func (s *server) getEvent(w http.ResponseWriter, r *http.Request, u user) {
	tenantID, id := r.PathValue("tenant"), r.PathValue("event")
	if !eventPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	if err := s.tenantTx(r.Context(), u, tenantID, func(pgx.Tx) error { return nil }); err != nil {
		fail(w, err)
		return
	}
	events, err := s.events(r.Context(), tenantID, []string{id})
	if err != nil {
		reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
		return
	}
	if len(events) == 0 {
		fail(w, errNotFound)
		return
	}
	reply(w, http.StatusOK, map[string]any{"event": events[0]})
}

// events: ambil event berdasarkan id dari index tenant (tenantID wajib sudah lolos tenantTx).
func (s *server) events(ctx context.Context, tenantID string, ids []string) ([]json.RawMessage, error) {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if eventPattern.MatchString(id) && len(valid) < 100 {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return []json.RawMessage{}, nil
	}
	res, err := s.osSearch(ctx, tenantID, map[string]any{"size": len(valid), "sort": []any{map[string]string{"event_time": "desc"}},
		"query": map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"terms": map[string]any{"event_id": valid}}}}}})
	if err != nil {
		return nil, err
	}
	return res["events"].([]json.RawMessage), nil
}
