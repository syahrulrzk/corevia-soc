package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"corevia/services/internal/retention"
)

// enforcer menghapus index harian yang melewati retensi tenant (doc/architecture.md §4).
type enforcer struct {
	base   string
	db     *pgxpool.Pool
	dryRun bool
}

func (e *enforcer) loop(ctx context.Context, every time.Duration) {
	wait := 30 * time.Second // beri waktu worker siap dulu
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := e.run(ctx, time.Now()); err != nil && ctx.Err() == nil {
			log.Printf("retensi: %v", err)
		}
		wait = every
	}
}

func (e *enforcer) run(ctx context.Context, now time.Time) error {
	policy := map[string]int{}
	rows, err := e.db.Query(ctx, "SELECT tenant_id::text, retention_days FROM app_retention_targets()")
	if err != nil {
		return fmt.Errorf("baca policy: %w", err)
	}
	for rows.Next() {
		var tenant string
		var days int
		if err := rows.Scan(&tenant, &days); err != nil {
			rows.Close()
			return err
		}
		policy[tenant] = days
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	out, err := call(ctx, "GET", e.base+"/_cat/indices/events-*?format=json&h=index&expand_wildcards=open", "application/json", nil)
	if err != nil {
		return fmt.Errorf("daftar index: %w", err)
	}
	var list []struct {
		Index string `json:"index"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return fmt.Errorf("daftar index tidak terbaca: %w", err)
	}
	names := make([]string, 0, len(list))
	for _, x := range list {
		names = append(names, x.Index)
	}

	// Tenant yang dihapus: semua event-nya dibersihkan (retention_days 0 di catatan).
	gone := map[string]bool{}
	drows, err := e.db.Query(ctx, "SELECT tenant_id::text FROM app_deleted_tenants()")
	if err != nil {
		return fmt.Errorf("baca tenant terhapus: %w", err)
	}
	for drows.Next() {
		var t string
		if err := drows.Scan(&t); err != nil {
			drows.Close()
			return err
		}
		gone[t] = true
	}
	drows.Close()
	targets := retention.Expired(names, policy, now)
	for tenant, list := range retention.Purge(names, gone) {
		targets[tenant] = list
		policy[tenant] = 0
	}

	for tenant, expired := range targets {
		days := policy[tenant]
		var deleted []string
		var failure error
		for _, name := range expired {
			if !e.dryRun {
				// Nama persis hasil Parse, tidak pernah wildcard.
				if err := deleteIndex(ctx, e.base, name); err != nil {
					failure = err
					break
				}
			}
			deleted = append(deleted, name)
		}
		var msg *string
		if failure != nil {
			s := failure.Error()
			msg = &s
		}
		cutoff := retention.Cutoff(now, days)
		if _, err := e.db.Exec(ctx, "SELECT app_record_retention_run($1, $2, $3, $4, $5, $6)",
			tenant, days, cutoff, deleted, e.dryRun, msg); err != nil {
			log.Printf("retensi: catat run %s: %v", tenant, err)
		}
		log.Printf("retensi tenant=%s hari=%d cutoff=%s dihapus=%d dry_run=%v gagal=%v",
			tenant, days, cutoff.Format("2006-01-02"), len(deleted), e.dryRun, failure)
	}
	return nil
}

func deleteIndex(ctx context.Context, base, name string) error {
	req, err := http.NewRequestWithContext(ctx, "DELETE", base+"/"+name, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode != http.StatusNotFound { // 404: sudah tidak ada
		return fmt.Errorf("hapus %s: status %d", name, res.StatusCode)
	}
	return nil
}
