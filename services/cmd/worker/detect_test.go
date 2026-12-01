package main

// Tes integrasi deteksi: PostgreSQL + OpenSearch dev asli, webhook palsu.
// Dilewati jika CORE_TEST_APP_DB / CORE_TEST_OWNER_DB kosong (dijalankan deploy/dev/test-core-api.sh).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"corevia/services/internal/notify"
	"corevia/services/internal/secret"
)

func TestWorkerDetection(t *testing.T) {
	appDB, ownerDB := os.Getenv("CORE_TEST_APP_DB"), os.Getenv("CORE_TEST_OWNER_DB")
	if appDB == "" || ownerDB == "" {
		t.Skip("CORE_TEST_APP_DB / CORE_TEST_OWNER_DB kosong")
	}
	ctx := context.Background()
	base := os.Getenv("OPENSEARCH_URL")
	if base == "" {
		base = "http://127.0.0.1:19200"
	}
	pool, err := pgxpool.New(ctx, appDB)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	owner, err := pgx.Connect(ctx, ownerDB)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	cleanup := func() {
		_, _ = owner.Exec(ctx, `DELETE FROM alerts WHERE tenant_id IN (SELECT id FROM tenants WHERE slug LIKE 'zz-wd-%');
			DELETE FROM audit_log WHERE tenant_id IN (SELECT id FROM tenants WHERE slug LIKE 'zz-wd-%');
			DELETE FROM tenants WHERE slug LIKE 'zz-wd-%'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	var ta, tb string
	if err := owner.QueryRow(ctx, "INSERT INTO tenants (slug, name) VALUES ('zz-wd-a', 'WD A') RETURNING id").Scan(&ta); err != nil {
		t.Fatal(err)
	}
	_ = owner.QueryRow(ctx, "INSERT INTO tenants (slug, name) VALUES ('zz-wd-b', 'WD B') RETURNING id").Scan(&tb)
	box, _ := secret.New(strings.Repeat("cd", 32))

	// Webhook palsu: hitung notifikasi dan cek tanda tangan ada.
	var mu sync.Mutex
	var received []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &m)
		if r.Header.Get("X-Corevia-Signature") == "" {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		received = append(received, m)
		mu.Unlock()
	}))
	defer hook.Close()
	old := notify.HTTPClient
	notify.HTTPClient = hook.Client() // klien asli memblokir loopback
	defer func() { notify.HTTPClient = old }()

	chID := "11111111-2222-4333-8444-555555555555"
	enc, _ := box.Seal([]byte("hook-secret"), "notify:"+chID)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO detection_rules (tenant_id, name, kind, severity, filters, group_by, threshold, window_minutes)
		  VALUES ($1, 'Brute force', 'threshold', 'high', '{"q":"\"failed password\""}', 'source_ip', 10, 5),
		         ($1, 'IOC', 'ioc', 'medium', '{}', NULL, 1, 10),
		         ($2, 'Brute force B', 'threshold', 'high', '{"q":"\"failed password\""}', 'source_ip', 100, 5)`, []any{ta, tb}},
		{`INSERT INTO iocs (tenant_id, type, value, severity) VALUES ($1, 'ip', '198.51.100.66', 'critical'), ($2, 'ip', '203.0.113.7', 'high')`, []any{ta, tb}},
		{`INSERT INTO notification_channels (id, tenant_id, name, kind, target, secret_enc, min_severity) VALUES ($1, $2, 'hook', 'webhook', $3, $4, 'high')`,
			[]any{chID, ta, hook.URL, enc}},
	} {
		if _, err := owner.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}

	// Event: 12 login gagal dari 203.0.113.7 + 1 event dari IP IOC di A; tenant B punya event serupa (ambangnya tidak tercapai).
	var bulk bytes.Buffer
	now := time.Now().UTC()
	doc := func(tenant string, i int, ip, msg string) {
		fmt.Fprintf(&bulk, `{"index":{"_index":"events-%s-zzwd"}}`+"\n"+`{"event_id":"%064x","tenant_id":"%s","integration_id":"x","event_time":"%s","ingestion_time":"%s","source_type":"generic","source_name":"zz","severity":"medium","source_ip":"%s","message":"%s","raw_event":"x"}`+"\n",
			tenant, i, tenant, now.Add(-time.Duration(i)*time.Second).Format(time.RFC3339), now.Format(time.RFC3339), ip, msg)
	}
	for i := 1; i <= 12; i++ {
		doc(ta, i, "203.0.113.7", "Failed password for root")
	}
	doc(ta, 100, "198.51.100.66", "koneksi masuk")
	for i := 200; i < 205; i++ {
		doc(tb, i, "203.0.113.7", "Failed password for admin")
	}
	for _, tn := range []string{ta, tb} {
		name := "events-" + tn + "-zzwd"
		t.Cleanup(func() {
			req, _ := http.NewRequest("DELETE", base+"/"+name, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				res.Body.Close()
			}
		})
	}
	if out, err := call(ctx, "POST", base+"/_bulk?refresh=true", "application/x-ndjson", bulk.Bytes()); err != nil || bytes.Contains(out, []byte(`"errors":true`)) {
		t.Skipf("OpenSearch tidak tersedia / bulk gagal: %v %s", err, out)
	}

	d := &detector{base: base, db: pool, box: box, appURL: "https://soc.example"}
	if err := d.run(ctx); err != nil {
		t.Fatal(err)
	}
	type alert struct {
		Tenant, Rule, Group, Severity string
		Count, Events                 int
	}
	alerts := func() []alert {
		rows, _ := owner.Query(ctx, `SELECT t.slug, a.rule_name, a.group_value, a.severity, a.event_count, cardinality(a.event_ids)
			FROM alerts a JOIN tenants t ON t.id = a.tenant_id WHERE t.slug LIKE 'zz-wd-%' ORDER BY a.rule_name`)
		list, _ := pgx.CollectRows(rows, func(r pgx.CollectableRow) (alert, error) {
			var a alert
			err := r.Scan(&a.Tenant, &a.Rule, &a.Group, &a.Severity, &a.Count, &a.Events)
			return a, err
		})
		return list
	}
	got := alerts()
	want := []alert{{"zz-wd-a", "Brute force", "203.0.113.7", "high", 12, 5}, {"zz-wd-a", "IOC", "198.51.100.66", "critical", 1, 1}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("alert = %v, mau %v (tenant B tidak boleh punya alert: ambang 100, IOC B hanya untuk B)", got, want)
	}
	mu.Lock()
	n := len(received)
	mu.Unlock()
	if n != 2 || !strings.Contains(fmt.Sprint(received), "https://soc.example/alerts?tenant="+ta) {
		t.Errorf("notifikasi = %d %v, mau 2", n, received)
	}
	var lastErr *string
	_ = owner.QueryRow(ctx, "SELECT last_error FROM notification_channels WHERE id = $1", chID).Scan(&lastErr)
	if lastErr != nil {
		t.Errorf("last_error channel: %s", *lastErr)
	}

	// Putaran berikutnya (aturan dipaksa jatuh tempo): kejadian yang sama tidak membuat alert atau notifikasi baru.
	doc(ta, 13, "203.0.113.7", "Failed password for root")
	bulk.Reset()
	doc(ta, 13, "203.0.113.7", "Failed password for root")
	_, _ = call(ctx, "POST", base+"/_bulk?refresh=true", "application/x-ndjson", bulk.Bytes())
	_, _ = owner.Exec(ctx, "UPDATE detection_rules SET last_run_at = NULL WHERE tenant_id = $1", ta)
	if err := d.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := alerts(); len(got) != 2 || got[0].Count != 13 {
		t.Errorf("dedup: %v (jumlah alert tetap 2, hitungan naik ke 13)", got)
	}
	mu.Lock()
	n = len(received)
	mu.Unlock()
	if n != 2 {
		t.Errorf("notifikasi dikirim ulang untuk alert yang sama: %d", n)
	}
	// Aturan yang baru dijalankan tidak jatuh tempo lagi dalam satu menit.
	var due int
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM app_detection_due() WHERE tenant_id = $1", ta).Scan(&due)
	if due != 0 {
		t.Errorf("aturan masih jatuh tempo: %d", due)
	}
}
