package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNormalizeIOC(t *testing.T) {
	cases := []struct{ typ, in, wantType, want string }{
		{"", " 203.0.113.7 ", "ip", "203.0.113.7"},
		{"", "203.0.113.9/24", "ip", "203.0.113.0/24"},
		{"", "203[.]0[.]113[.]5", "ip", "203.0.113.5"},
		{"", "::ffff:198.51.100.1", "ip", "198.51.100.1"},
		{"", "2001:db8::/48", "ip", "2001:db8::/48"},
		{"", "44D88612FEA8A8F36DE82E1278ABB02F", "hash", "44d88612fea8a8f36de82e1278abb02f"},
		{"", "hxxps://evil[.]example/login?a=1", "url", "https://evil.example/login?a=1"},
		{"", "Evil-Domain.Example.", "domain", "evil-domain.example"},
		{"", "xn--80ak6aa92e.com", "domain", "xn--80ak6aa92e.com"},
		{"domain", "203.0.113.7", "domain", ""},
	}
	for _, c := range cases {
		typ, got, ok := normalizeIOC(c.typ, c.in)
		if c.want == "" {
			if ok {
				t.Errorf("%q: diterima sebagai %s %q, mau ditolak", c.in, typ, got)
			}
			continue
		}
		if !ok || typ != c.wantType || got != c.want {
			t.Errorf("%q = %s %q (%v), mau %s %q", c.in, typ, got, ok, c.wantType, c.want)
		}
	}
	for _, bad := range []string{"", "0.0.0.0", "10.0.0.0/4", "::/0", "localhost", "not a domain", "ftp://x.example", "abc123", strings.Repeat("a", 501)} {
		if typ, got, ok := normalizeIOC("", bad); ok {
			t.Errorf("%q diterima sebagai %s %q", bad, typ, got)
		}
	}
}

func TestAPIThreatIntel(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	base := "/v1/tenants/" + h.ta + "/iocs"

	// Event uji di index tenant A (dan satu di B yang tidak boleh ikut tercocokkan).
	index := func(tenant string, docs ...string) {
		name := "events-" + tenant + "-zztest"
		t.Cleanup(func() {
			req, _ := http.NewRequest("DELETE", searchURL()+"/"+name, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				res.Body.Close()
			}
		})
		var body bytes.Buffer
		for _, d := range docs {
			body.WriteString(`{"index":{}}` + "\n" + d + "\n")
		}
		res, err := http.Post(searchURL()+"/"+name+"/_bulk?refresh=true", "application/x-ndjson", &body)
		if err != nil {
			t.Skipf("OpenSearch tidak tersedia: %v", err)
		}
		defer res.Body.Close()
		var out struct {
			Errors bool `json:"errors"`
		}
		_ = json.NewDecoder(res.Body).Decode(&out)
		if res.StatusCode != 200 || out.Errors {
			t.Fatalf("bulk: %d errors=%v", res.StatusCode, out.Errors)
		}
	}
	now := time.Now().UTC()
	ev := func(tenant, id string, ago time.Duration, extra string) string {
		if !strings.Contains(extra, `"raw_event"`) {
			extra += `,"raw_event":"x"`
		}
		return fmt.Sprintf(`{"event_id":"%064s","tenant_id":"%s","integration_id":"x","event_time":"%s","ingestion_time":"%s","source_type":"generic","source_name":"zz","severity":"high",%s}`,
			id, tenant, now.Add(-ago).Format(time.RFC3339), now.Format(time.RFC3339), extra)
	}
	index(h.ta,
		ev(h.ta, "a1", time.Hour, `"source_ip":"203.0.113.7","message":"login gagal"`),
		ev(h.ta, "a2", 2*time.Hour, `"destination_ip":"198.51.100.20","message":"koneksi keluar"`),
		ev(h.ta, "a3", 3*time.Hour, `"hostname":"web-1","message":"download dari evil.example selesai","raw_event":"file sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`),
		ev(h.ta, "a4", 10*24*time.Hour, `"source_ip":"203.0.113.7"`),
		ev(h.ta, "a5", time.Hour, `"source_ip":"192.0.2.1"`))
	index(h.tb, ev(h.tb, "b1", time.Hour, `"source_ip":"203.0.113.7"`))

	// Viewer hanya membaca; analyst boleh menambah.
	if code, b := h.do("GET", base, "zz-api-sub-v", nil); code != 200 || b["can_write"] != false {
		t.Errorf("viewer daftar IOC: %d %v", code, b)
	}
	if code, _ := h.do("POST", base, "zz-api-sub-v", map[string]any{"items": []map[string]string{{"value": "203.0.113.7"}}}); code != 403 {
		t.Errorf("viewer menambah IOC: %d, mau 403", code)
	}
	code, b := h.do("POST", base, "zz-api-sub-a", map[string]any{"items": []map[string]string{
		{"value": "203.0.113.7", "description": "brute force"}, {"value": "198.51.100.0/24", "severity": "critical"},
		{"value": "evil[.]example"}, {"value": strings.Repeat("a", 64)}, {"value": "https://unused.example/x"},
		{"value": "203.0.113.7"}, {"value": "bukan ioc"},
	}})
	if code != 200 || b["added"] != float64(5) || b["duplicates"] != float64(1) || b["invalid_count"] != float64(1) {
		t.Fatalf("tambah IOC: %d %v", code, b)
	}
	if code, b := h.do("POST", base, "zz-api-sub-a", map[string]any{"items": []map[string]string{{"value": "203.0.113.7"}}}); code != 200 || b["added"] != float64(0) || b["duplicates"] != float64(1) {
		t.Errorf("tambah ulang: %d %v", code, b)
	}
	for name, body := range map[string]any{
		"semua invalid": map[string]any{"items": []map[string]string{{"value": "???"}}},
		"tipe aneh":     map[string]any{"items": []map[string]string{{"type": "email", "value": "a@b.c"}}},
		"severity aneh": map[string]any{"items": []map[string]string{{"value": "203.0.113.8", "severity": "panic"}}},
		"kedaluwarsa":   map[string]any{"items": []map[string]string{{"value": "203.0.113.8"}}, "expires_days": 3},
		"kosong":        map[string]any{"items": []map[string]string{}},
	} {
		if code, _ := h.do("POST", base, "zz-api-sub-a", body); code != 400 {
			t.Errorf("%s: %d, mau 400", name, code)
		}
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/iocs", "zz-api-sub-a", nil); code != 404 {
		t.Errorf("IOC tenant B: %d, mau 404", code)
	}

	_, b = h.do("GET", base, "zz-api-sub-a", nil)
	ids := map[string]string{}
	for _, x := range b["iocs"].([]any) {
		m := x.(map[string]any)
		ids[m["value"].(string)] = m["id"].(string)
	}
	if len(ids) != 5 || ids["198.51.100.0/24"] == "" || ids["evil.example"] == "" {
		t.Fatalf("daftar IOC: %v", ids)
	}

	// Pencocokan 24 jam: IP (source), CIDR (destination), domain (message), hash (raw_event). Event 10 hari lalu dan tenant B tidak ikut.
	code, b = h.do("GET", base+"/matches?range=24h", "zz-api-sub-v", nil)
	if code != 200 || b["checked"] != float64(5) || b["matched_events"] != float64(3) {
		t.Fatalf("matches 24h: %d %v", code, b)
	}
	hits := map[string]float64{}
	for _, x := range b["matches"].([]any) {
		m := x.(map[string]any)
		hits[m["ioc_id"].(string)] = m["hits"].(float64)
	}
	want := map[string]float64{ids["203.0.113.7"]: 1, ids["198.51.100.0/24"]: 1, ids["evil.example"]: 1, ids[strings.Repeat("a", 64)]: 1}
	if fmt.Sprint(hits) != fmt.Sprint(want) {
		t.Errorf("hits = %v, mau %v", hits, want)
	}
	if evs := b["events"].([]any); len(evs) != 3 || len(evs[0].(map[string]any)["ioc_ids"].([]any)) != 1 {
		t.Errorf("events: %v", evs)
	}
	if _, b = h.do("GET", base+"/matches?range=30d", "zz-api-sub-a", nil); b["matched_events"] != float64(4) {
		t.Errorf("matches 30d: %v", b["matched_events"])
	}
	if code, _ := h.do("GET", base+"/matches?range=99d", "zz-api-sub-a", nil); code != 400 {
		t.Errorf("range tidak valid: %d", code)
	}

	// Nonaktif dan hapus: tidak lagi dicocokkan; viewer tidak boleh; tercatat di audit.
	if code, _ := h.do("POST", base+"/"+ids["203.0.113.7"]+"/enabled", "zz-api-sub-v", map[string]bool{"enabled": false}); code != 403 {
		t.Errorf("viewer nonaktifkan: %d", code)
	}
	if code, _ := h.do("POST", base+"/"+ids["203.0.113.7"]+"/enabled", "zz-api-sub-a", map[string]bool{"enabled": false}); code != 200 {
		t.Errorf("nonaktifkan: %d", code)
	}
	if code, _ := h.do("DELETE", base+"/"+ids["evil.example"], "zz-api-sub-a", nil); code != 200 {
		t.Errorf("hapus: %d", code)
	}
	if code, _ := h.do("DELETE", "/v1/tenants/"+h.tb+"/iocs/"+ids["evil.example"], "zz-api-sub-admin", nil); code != 404 {
		t.Errorf("hapus IOC A lewat tenant B: %d, mau 404", code)
	}
	if _, b = h.do("GET", base+"/matches?range=24h", "zz-api-sub-a", nil); b["checked"] != float64(3) || b["matched_events"] != float64(2) {
		t.Errorf("setelah nonaktif/hapus: checked=%v matched=%v", b["checked"], b["matched_events"])
	}
	var audits int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action IN ('ioc.add','ioc.update','ioc.delete')", h.ta).Scan(&audits)
	if audits != 3 {
		t.Errorf("audit IOC = %d, mau 3 (tambah, nonaktif, hapus; tambah ulang tanpa hasil tidak dicatat)", audits)
	}

	// Banyak IOC (beberapa batch): tetap di bawah batas klausa OpenSearch, dan IOC di batch terakhir tetap tercocokkan.
	many := make([]map[string]string, 0, 450)
	for i := range 449 {
		many = append(many, map[string]string{"value": fmt.Sprintf("bad%d.example", i)})
	}
	many = append(many, map[string]string{"value": "web-1"}) // bukan domain valid -> ditolak
	many = append(many[:449], map[string]string{"value": "192.0.2.1"})
	if code, b := h.do("POST", base, "zz-api-sub-a", map[string]any{"items": many}); code != 200 || b["added"] != float64(450) {
		t.Fatalf("tambah 450 IOC: %d %v", code, b)
	}
	code, b = h.do("GET", base+"/matches?range=24h", "zz-api-sub-a", nil)
	if code != 200 || b["checked"] != float64(453) || b["matched_events"] != float64(3) {
		t.Errorf("matches 453 IOC: %d checked=%v matched=%v err=%v", code, b["checked"], b["matched_events"], b["error"])
	}
}
