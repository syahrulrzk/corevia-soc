package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"corevia/services/internal/detect"
	"corevia/services/internal/notify"
	"corevia/services/internal/secret"
)

// detector menjalankan aturan deteksi yang jatuh tempo (tiap menit), mencatat alert (dedup di
// app_record_alert), lalu mengirim notifikasi untuk alert baru.
type detector struct {
	base   string // OpenSearch
	db     *pgxpool.Pool
	box    *secret.Box // dekripsi secret channel; nil = notifikasi nonaktif
	appURL string
}

type dueRule struct {
	detect.Rule
	tenantID, tenantName string
	suppress             int
}

func (d *detector) loop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := d.run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("deteksi: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// searcher: hanya index tenant ini, plus filter tenant_id sebagai lapis kedua.
func (d *detector) searcher(tenantID string) detect.Searcher {
	return func(ctx context.Context, body map[string]any) ([]byte, error) {
		if !tenantPattern.MatchString(tenantID) {
			return nil, fmt.Errorf("tenant id tidak valid")
		}
		q := body["query"].(map[string]any)["bool"].(map[string]any)
		f, _ := q["filter"].([]any)
		q["filter"] = append(f, map[string]any{"term": map[string]string{"tenant_id": tenantID}})
		b, _ := json.Marshal(body)
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return call(ctx, "POST", d.base+"/events-"+tenantID+"-*/_search?ignore_unavailable=true&allow_no_indices=true", "application/json", b)
	}
}

func (d *detector) iocSource(tenantID string) detect.IOCSource {
	return func(ctx context.Context) ([]detect.IOCEntry, error) {
		rows, err := d.db.Query(ctx, "SELECT id, type, value, severity FROM app_detection_iocs($1)", tenantID)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(r pgx.CollectableRow) (detect.IOCEntry, error) {
			var e detect.IOCEntry
			err := r.Scan(&e.ID, &e.Type, &e.Value, &e.Severity)
			return e, err
		})
	}
}

func (d *detector) run(ctx context.Context) error {
	rows, err := d.db.Query(ctx, `SELECT id, tenant_id, tenant_name, name, kind, severity, filters, coalesce(group_by, ''), threshold,
		window_minutes, suppress_minutes FROM app_detection_due()`)
	if err != nil {
		return err
	}
	rules, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (dueRule, error) {
		var x dueRule
		var filters []byte
		var window int
		err := r.Scan(&x.ID, &x.tenantID, &x.tenantName, &x.Name, &x.Kind, &x.Severity, &filters, &x.GroupBy, &x.Threshold, &window, &x.suppress)
		x.Window = time.Duration(window) * time.Minute
		if err == nil {
			err = json.Unmarshal(filters, &x.Filters)
		}
		return x, err
	})
	if err != nil {
		return err
	}
	for _, r := range rules {
		if ctx.Err() != nil {
			return nil
		}
		now := time.Now()
		var msg *string
		if err := d.evaluate(ctx, r, now); err != nil {
			s := err.Error()
			msg = &s
			log.Printf("deteksi %s (%s): %v", r.Name, r.tenantName, err)
		}
		if _, err := d.db.Exec(ctx, "SELECT app_detection_finish($1, $2, $3)", r.ID, now, msg); err != nil {
			return err
		}
	}
	return nil
}

func (d *detector) evaluate(ctx context.Context, r dueRule, now time.Time) error {
	findings, err := detect.Evaluate(ctx, d.searcher(r.tenantID), d.iocSource(r.tenantID), r.Rule, now)
	if err != nil {
		return err
	}
	for _, f := range findings {
		if f.FirstSeen.IsZero() {
			f.FirstSeen = now
		}
		if f.LastSeen.IsZero() {
			f.LastSeen = now
		}
		if f.EventIDs == nil {
			f.EventIDs = []string{}
		}
		var id string
		var isNew bool
		if err := d.db.QueryRow(ctx, "SELECT alert_id, is_new FROM app_record_alert($1, $2, $3, $4, $5, $6, $7, $8)",
			r.ID, f.Group, f.Severity, f.Title, f.Count, f.FirstSeen, f.LastSeen, f.EventIDs).Scan(&id, &isNew); err != nil {
			return err
		}
		if isNew {
			log.Printf("alert baru %s: %s", r.tenantName, f.Title)
			d.notify(ctx, r, f, id)
		}
	}
	return nil
}

func (d *detector) notify(ctx context.Context, r dueRule, f detect.Finding, alertID string) {
	if d.box == nil {
		return
	}
	rows, err := d.db.Query(ctx, "SELECT id, kind, target, secret_enc FROM app_notification_targets($1, $2)", r.tenantID, f.Severity)
	if err != nil {
		log.Printf("notifikasi: %v", err)
		return
	}
	type target struct {
		id, kind, target string
		enc              []byte
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (target, error) {
		var t target
		err := row.Scan(&t.id, &t.kind, &t.target, &t.enc)
		return t, err
	})
	if err != nil {
		log.Printf("notifikasi: %v", err)
		return
	}
	a := notify.Alert{ID: alertID, Tenant: r.tenantName, Rule: r.Name, Severity: f.Severity, Title: f.Title, Group: f.Group,
		EventCount: f.Count, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen}
	if d.appURL != "" {
		a.URL = d.appURL + "/alerts?tenant=" + url.QueryEscape(r.tenantID)
	}
	for _, t := range targets {
		var sec []byte
		if t.enc != nil {
			if sec, err = d.box.Open(t.enc, "notify:"+t.id); err != nil {
				log.Printf("notifikasi %s: secret tidak bisa dibuka", t.id)
				continue
			}
		}
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := notify.Send(sctx, t.kind, t.target, sec, a)
		cancel()
		var msg *string
		if err != nil {
			s := err.Error()
			msg = &s
			log.Printf("notifikasi %s gagal: %v", t.id, err)
		}
		_, _ = d.db.Exec(ctx, "SELECT app_notification_result($1, $2)", t.id, msg)
	}
}
