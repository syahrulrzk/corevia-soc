package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAPIDetection(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	base := "/v1/tenants/" + h.ta

	// Event tenant A: 11 login gagal dari satu IP.
	name := "events-" + h.ta + "-zzdet"
	t.Cleanup(func() {
		req, _ := http.NewRequest("DELETE", searchURL()+"/"+name, nil)
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
		}
	})
	var bulk bytes.Buffer
	now := time.Now().UTC()
	ids := []string{}
	for i := 1; i <= 11; i++ {
		id := fmt.Sprintf("%064x", 0xd00+i)
		ids = append(ids, id)
		fmt.Fprintf(&bulk, `{"index":{}}`+"\n"+`{"event_id":"%s","tenant_id":"%s","integration_id":"x","event_time":"%s","ingestion_time":"%s","source_type":"generic","source_name":"zz","severity":"medium","source_ip":"203.0.113.9","message":"Failed password for root","raw_event":"x"}`+"\n",
			id, h.ta, now.Add(-time.Duration(i)*time.Second).Format(time.RFC3339), now.Format(time.RFC3339))
	}
	res, err := http.Post(searchURL()+"/"+name+"/_bulk?refresh=true", "application/x-ndjson", &bulk)
	if err != nil {
		t.Skipf("OpenSearch tidak tersedia: %v", err)
	}
	res.Body.Close()

	// Aturan: viewer/analyst hanya baca; Platform Admin mengelola.
	if code, b := h.do("GET", base+"/detections", "zz-api-sub-v", nil); code != 200 || b["can_manage"] != false || len(b["templates"].([]any)) < 5 {
		t.Errorf("viewer daftar aturan: %d %v", code, b)
	}
	if code, _ := h.do("POST", base+"/detections", "zz-api-sub-a", map[string]string{"template": "brute-force"}); code != 403 {
		t.Errorf("analyst membuat aturan: %d, mau 403", code)
	}
	for label, bad := range map[string]map[string]any{
		"template":     {"template": "tidak-ada"},
		"tanpa filter": {"name": "Semua event", "kind": "threshold", "severity": "low", "threshold": 1, "window_minutes": 5},
		"group_by":     {"name": "Aturan x", "kind": "threshold", "severity": "low", "filters": map[string]string{"q": "x"}, "group_by": "raw_event", "threshold": 1, "window_minutes": 5},
		"window":       {"name": "Aturan x", "kind": "threshold", "severity": "low", "filters": map[string]string{"q": "x"}, "threshold": 1, "window_minutes": 5000},
		"ip":           {"name": "Aturan x", "kind": "threshold", "severity": "low", "filters": map[string]string{"ip": "1.2.3"}, "threshold": 1, "window_minutes": 5},
		"mitre":        {"name": "Aturan x", "kind": "threshold", "severity": "low", "filters": map[string]string{"q": "x"}, "threshold": 1, "window_minutes": 5, "mitre": []string{"drop"}},
	} {
		if code, _ := h.do("POST", base+"/detections", "zz-api-sub-admin", bad); code != 400 {
			t.Errorf("aturan %s tidak valid: %d, mau 400", label, code)
		}
	}
	code, b := h.do("POST", base+"/detections", "zz-api-sub-admin", map[string]string{"template": "brute-force"})
	if code != 200 {
		t.Fatalf("tambah dari template: %d %v", code, b)
	}
	ruleID := b["id"].(string)
	if code, _ := h.do("POST", base+"/detections", "zz-api-sub-admin", map[string]string{"template": "brute-force"}); code != 409 {
		t.Errorf("nama aturan dobel: %d, mau 409", code)
	}
	if code, _ := h.do("POST", base+"/detections", "zz-api-sub-admin", map[string]string{"template": "ioc-match"}); code != 200 {
		t.Errorf("aturan IOC: %d", code)
	}
	if code, _ := h.do("POST", base+"/detections", "zz-api-sub-admin", map[string]any{"name": "IOC kedua", "kind": "ioc", "severity": "high", "window_minutes": 10}); code != 409 {
		t.Errorf("aturan IOC kedua: %d, mau 409", code)
	}

	// Uji aturan memakai data nyata tanpa membuat alert.
	code, b = h.do("POST", base+"/detections/test", "zz-api-sub-admin", map[string]string{"template": "brute-force"})
	if code != 200 || len(b["findings"].([]any)) != 1 || !strings.Contains(fmt.Sprint(b["findings"]), "203.0.113.9") {
		t.Errorf("uji aturan: %d %v", code, b)
	}
	if code, _ := h.do("POST", base+"/detections/test", "zz-api-sub-a", map[string]string{"template": "brute-force"}); code != 403 {
		t.Errorf("analyst uji aturan: %d, mau 403", code)
	}
	// Ubah ambang menjadi 50: tidak memicu lagi.
	edit := map[string]any{"id": ruleID, "name": "Brute force login", "kind": "threshold", "severity": "high", "enabled": true,
		"filters": map[string]string{"q": `"failed password"`}, "group_by": "source_ip", "threshold": 50, "window_minutes": 5, "suppress_minutes": 60}
	if code, _ := h.do("POST", base+"/detections", "zz-api-sub-admin", edit); code != 200 {
		t.Errorf("ubah aturan: %d", code)
	}
	if _, b := h.do("POST", base+"/detections/test", "zz-api-sub-admin", edit); len(b["findings"].([]any)) != 0 {
		t.Errorf("ambang 50 masih memicu: %v", b)
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/detections", "zz-api-sub-a", edit); code != 404 {
		t.Errorf("analyst A ubah aturan di B: %d, mau 404", code)
	}

	// Alert (dicatat seperti worker) -> daftar, status, insiden.
	var alertID string
	if err := h.owner.QueryRow(ctx, "SELECT alert_id FROM app_record_alert($1, '203.0.113.9', 'high', 'Brute force login: source_ip 203.0.113.9', 11, now() - interval '1 minute', now(), $2)",
		ruleID, ids[:5]).Scan(&alertID); err != nil {
		t.Fatal(err)
	}
	if code, b := h.do("GET", base+"/alerts", "zz-api-sub-v", nil); code != 200 || len(b["alerts"].([]any)) != 1 || b["can_write"] != false {
		t.Errorf("viewer daftar alert: %d %v", code, b)
	}
	if code, b := h.do("GET", "/v1/tenants/"+h.tb+"/alerts", "zz-api-sub-b", nil); code != 200 || len(b["alerts"].([]any)) != 0 {
		t.Errorf("alert A terlihat di B: %d %v", code, b)
	}
	if code, _ := h.do("POST", base+"/alerts/"+alertID+"/status", "zz-api-sub-v", map[string]string{"status": "acknowledged"}); code != 403 {
		t.Errorf("viewer acknowledge: %d, mau 403", code)
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/alerts/"+alertID+"/status", "zz-api-sub-b", map[string]string{"status": "closed"}); code != 404 {
		t.Errorf("analyst B menutup alert A: %d, mau 404", code)
	}
	if code, _ := h.do("POST", base+"/alerts/"+alertID+"/status", "zz-api-sub-a", map[string]string{"status": "acknowledged"}); code != 200 {
		t.Errorf("analyst acknowledge: %d", code)
	}
	code, b = h.do("POST", base+"/alerts/"+alertID+"/incident", "zz-api-sub-a", nil)
	if code != 201 {
		t.Fatalf("alert -> insiden: %d %v", code, b)
	}
	var linked, events int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM alerts WHERE id = $1 AND incident_id = $2", alertID, b["id"]).Scan(&linked)
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM incident_events WHERE incident_id = $1", b["id"]).Scan(&events)
	if linked != 1 || events != 5 {
		t.Errorf("insiden dari alert: tertaut=%d event=%d, mau 1/5", linked, events)
	}
	if code, _ := h.do("POST", base+"/alerts/"+alertID+"/incident", "zz-api-sub-a", nil); code != 409 {
		t.Errorf("insiden kedua dari alert yang sama: %d, mau 409", code)
	}

	// Channel: validasi, secret tidak pernah dikembalikan, tes kirim gagal dengan pesan jelas (webhook ke loopback diblokir).
	if code, _ := h.do("POST", base+"/channels", "zz-api-sub-a", map[string]any{"name": "SOC", "kind": "webhook", "target": "https://hooks.example/x", "min_severity": "high", "enabled": true}); code != 403 {
		t.Errorf("analyst membuat channel: %d, mau 403", code)
	}
	for label, bad := range map[string]map[string]any{
		"telegram tanpa token": {"name": "TG", "kind": "telegram", "target": "-100123", "min_severity": "high"},
		"telegram chat":        {"name": "TG", "kind": "telegram", "target": "bukan chat", "secret": "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ab", "min_severity": "high"},
		"webhook url":          {"name": "Hook", "kind": "webhook", "target": "ftp://x", "min_severity": "high"},
		"jenis":                {"name": "Mail", "kind": "email", "target": "a@b.c", "min_severity": "high"},
	} {
		if code, _ := h.do("POST", base+"/channels", "zz-api-sub-admin", bad); code != 400 {
			t.Errorf("channel %s: %d, mau 400", label, code)
		}
	}
	code, b = h.do("POST", base+"/channels", "zz-api-sub-admin", map[string]any{"name": "Telegram SOC", "kind": "telegram", "target": "-100123",
		"secret": "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ab", "min_severity": "high", "enabled": true})
	if code != 200 {
		t.Fatalf("channel telegram: %d %v", code, b)
	}
	tgID := b["id"].(string)
	code, b = h.do("POST", base+"/channels", "zz-api-sub-admin", map[string]any{"name": "Hook lokal", "kind": "webhook", "target": "http://127.0.0.1:9/x", "min_severity": "low", "enabled": true})
	if code != 200 {
		t.Fatalf("channel webhook: %d %v", code, b)
	}
	hookID := b["id"].(string)
	_, b = h.do("GET", base+"/detections", "zz-api-sub-a", nil)
	raw := fmt.Sprint(b["channels"])
	if !strings.Contains(raw, "Telegram SOC") || strings.Contains(raw, "AAEh") {
		t.Errorf("daftar channel: %s", raw)
	}
	var enc []byte
	_ = h.owner.QueryRow(ctx, "SELECT secret_enc FROM notification_channels WHERE id = $1", tgID).Scan(&enc)
	if len(enc) == 0 || bytes.Contains(enc, []byte("AAEh")) {
		t.Error("token bot tidak terenkripsi")
	}
	if code, b := h.do("POST", base+"/channels/"+hookID+"/test", "zz-api-sub-admin", nil); code != 502 || b["error"] != "notify_failed" {
		t.Errorf("tes webhook ke loopback: %d %v", code, b)
	}
	// Ubah channel tanpa mengirim ulang token: token lama dipakai.
	if code, _ := h.do("POST", base+"/channels", "zz-api-sub-admin", map[string]any{"id": tgID, "name": "Telegram SOC", "kind": "telegram", "target": "-100456", "min_severity": "critical", "enabled": true}); code != 200 {
		t.Errorf("ubah channel tanpa token: %d", code)
	}
	var enc2 []byte
	_ = h.owner.QueryRow(ctx, "SELECT secret_enc FROM notification_channels WHERE id = $1", tgID).Scan(&enc2)
	if !bytes.Equal(enc, enc2) {
		t.Error("token lama hilang saat channel diubah")
	}
	if code, _ := h.do("DELETE", "/v1/tenants/"+h.tb+"/channels/"+tgID, "zz-api-sub-admin", nil); code != 404 {
		t.Errorf("hapus channel A lewat tenant B: %d, mau 404", code)
	}
	if code, _ := h.do("DELETE", base+"/channels/"+tgID, "zz-api-sub-admin", nil); code != 200 {
		t.Errorf("hapus channel: %d", code)
	}
	if code, _ := h.do("DELETE", base+"/detections/"+ruleID, "zz-api-sub-admin", nil); code != 200 {
		t.Errorf("hapus aturan: %d", code)
	}
	var orphan int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM alerts WHERE id = $1 AND rule_id IS NULL", alertID).Scan(&orphan)
	if orphan != 1 {
		t.Error("alert ikut terhapus saat aturan dihapus (seharusnya tetap ada tanpa rule_id)")
	}
	var audits int
	_ = h.owner.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action IN
		('detection.create','detection.update','detection.delete','alert.update','alert.incident','notification.create','notification.update','notification.delete')`, h.ta).Scan(&audits)
	if audits != 10 { // 2 aturan dibuat, 1 diubah, 1 dihapus; 1 status alert; 1 insiden; 2 channel dibuat, 1 diubah, 1 dihapus
		t.Errorf("audit deteksi = %d, mau 10", audits)
	}
}
