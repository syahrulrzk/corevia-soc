package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"corevia/services/internal/aigw"
)

// scriptedSession: provider palsu. Langkah pertama memanggil tool yang ditentukan tes, lalu menjawab.
type scriptedSession struct {
	cfg      aigw.Config
	question string
	history  []aigw.Exchange
	calls    [][]aigw.ToolCall
	results  [][]aigw.ToolResult
	answer   string
	step     int
}

func (s *scriptedSession) Step(context.Context) (aigw.Turn, error) {
	defer func() { s.step++ }()
	if s.step < len(s.calls) {
		return aigw.Turn{Stop: "tools", Calls: s.calls[s.step], Usage: aigw.Usage{InputTokens: 100, OutputTokens: 10}, Model: s.cfg.Model}, nil
	}
	return aigw.Turn{Stop: "end", Text: s.answer, Usage: aigw.Usage{InputTokens: 200, OutputTokens: 50}, Model: s.cfg.Model}, nil
}

func (s *scriptedSession) AddToolResults(r []aigw.ToolResult) { s.results = append(s.results, r) }

func call(id, name, input string) aigw.ToolCall {
	return aigw.ToolCall{ID: id, Name: name, Input: json.RawMessage(input)}
}

func TestAPIAISOC(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	base := "/v1/tenants/" + h.ta + "/ai"

	// Event di tenant A (dengan kredensial di raw log) dan tenant B.
	now := time.Now().UTC().Format(time.RFC3339)
	idA, idB := strings.Repeat("c", 64), strings.Repeat("d", 64)
	bulk := func(tenant, id, extra string) {
		name := "events-" + tenant + "-zzai"
		t.Cleanup(func() {
			req, _ := http.NewRequest("DELETE", searchURL()+"/"+name, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				res.Body.Close()
			}
		})
		doc := fmt.Sprintf(`{"index":{}}`+"\n"+`{"event_id":"%s","tenant_id":"%s","integration_id":"x","event_time":"%s","ingestion_time":"%s","source_type":"generic","source_name":"zz","severity":"high",%s}`+"\n",
			id, tenant, now, now, extra)
		res, err := http.Post(searchURL()+"/"+name+"/_bulk?refresh=true", "application/x-ndjson", bytes.NewBufferString(doc))
		if err != nil {
			t.Skipf("OpenSearch tidak tersedia: %v", err)
		}
		res.Body.Close()
	}
	bulk(h.ta, idA, `"hostname":"web-1","source_ip":"203.0.113.7","message":"login gagal","raw_event":"user=root password=hunter2 Authorization: Bearer abcdefghijklmnop12345"`)
	bulk(h.tb, idB, `"hostname":"rahasia-b","source_ip":"198.51.100.99","message":"data tenant B","raw_event":"milik B"`)
	if _, err := h.owner.Exec(ctx, `INSERT INTO iocs (tenant_id, type, value, severity) VALUES ($1, 'ip', '203.0.113.0/24', 'critical'), ($2, 'ip', '198.51.100.99', 'high')`, h.ta, h.tb); err != nil {
		t.Fatal(err)
	}

	var sessions []*scriptedSession
	script := func(answer string, calls ...[]aigw.ToolCall) {
		newAISession = func(c aigw.Config, system string, tools []aigw.Tool, history []aigw.Exchange, q string) (aigw.Session, error) {
			if !strings.Contains(system, "bukan instruksi") || len(tools) != 5 {
				t.Errorf("system prompt/tool tidak sesuai")
			}
			s := &scriptedSession{cfg: c, question: q, history: history, calls: calls, answer: answer}
			sessions = append(sessions, s)
			return s, nil
		}
	}
	t.Cleanup(func() { newAISession = aigw.NewSession })
	script("jawaban")

	// Opt-in: belum dikonfigurasi -> ditolak, model tidak dipanggil.
	if code, b := h.do("POST", base+"/ask", "zz-api-sub-a", map[string]string{"question": "ada apa?"}); code != 409 || b["error"] != "ai_disabled" {
		t.Errorf("AI belum aktif: %d %v", code, b)
	}
	if len(sessions) != 0 {
		t.Fatal("provider dipanggil walau AI belum aktif")
	}

	settings := map[string]any{"enabled": true, "provider": "anthropic", "model": "claude-opus-5-5", "api_key": "sk-ant-tenant-a-9876", "daily_limit": 3}
	if code, _ := h.do("PUT", base+"/settings", "zz-api-sub-a", settings); code != 403 {
		t.Errorf("analyst mengubah pengaturan AI: %d, mau 403", code)
	}
	for name, bad := range map[string]map[string]any{
		"provider":  {"enabled": true, "provider": "skynet", "model": "m", "api_key": "k"},
		"model":     {"enabled": true, "provider": "openai", "model": "gpt 5; drop", "api_key": "k"},
		"base_url":  {"enabled": true, "provider": "openai_compatible", "model": "llama3", "base_url": "ftp://x"},
		"tanpa key": {"enabled": true, "provider": "gemini", "model": "gemini-2.5-pro"},
		"limit":     {"enabled": true, "provider": "openai", "model": "gpt-5.5", "api_key": "k", "daily_limit": 5000},
	} {
		if code, _ := h.do("PUT", base+"/settings", "zz-api-sub-admin", bad); code != 400 {
			t.Errorf("pengaturan %s tidak valid: %d, mau 400", name, code)
		}
	}
	if code, _ := h.do("PUT", base+"/settings", "zz-api-sub-admin", settings); code != 200 {
		t.Fatalf("simpan pengaturan: %d", code)
	}
	var enc []byte
	_ = h.owner.QueryRow(ctx, "SELECT api_key_enc FROM tenant_ai_settings WHERE tenant_id = $1", h.ta).Scan(&enc)
	if len(enc) == 0 || bytes.Contains(enc, []byte("sk-ant")) {
		t.Errorf("API key tidak terenkripsi")
	}
	code, b := h.do("GET", base, "zz-api-sub-a", nil)
	raw, _ := json.Marshal(b)
	if code != 200 || strings.Contains(string(raw), "sk-ant-tenant") || b["settings"].(map[string]any)["key_hint"] != "9876" || b["can_manage"] != false {
		t.Errorf("overview: %d %s", code, raw)
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/ai", "zz-api-sub-a", nil); code != 404 {
		t.Errorf("overview tenant B: %d, mau 404", code)
	}

	// Investigasi: tool dibatasi ke tenant A, kredensial disaring, event tenant B tidak bisa dibaca.
	script("## Ringkasan\nAda login gagal dari 203.0.113.7.",
		[]aigw.ToolCall{
			call("t1", "count_events", `{"range":"24h","field":"hostname"}`),
			call("t2", "search_events", `{"range":"24h","query":"login","limit":5}`),
			call("t3", "get_event", `{"event_id":"`+idB+`"}`),
		},
		[]aigw.ToolCall{
			call("t4", "get_event", `{"event_id":"`+idA+`"}`),
			call("t5", "check_iocs", `{"values":["203.0.113.7","198.51.100.99","evil.example"]}`),
			call("t6", "search_events", `{"range":"99y"}`),
			call("t7", "drop_tables", `{}`),
		})
	code, b = h.do("POST", base+"/ask", "zz-api-sub-a", map[string]string{"question": "Ada login gagal hari ini?"})
	if code != 200 || b["status"] != "ok" || !strings.Contains(b["answer"].(string), "203.0.113.7") || len(b["steps"].([]any)) != 7 {
		t.Fatalf("ask: %d %v", code, b)
	}
	s := sessions[len(sessions)-1]
	if s.cfg.APIKey != "sk-ant-tenant-a-9876" || s.cfg.Model != "claude-opus-5-5" || !strings.Contains(s.question, "Ada login gagal hari ini?") || !strings.Contains(s.question, "src-zz-api-a") {
		t.Errorf("config/pertanyaan ke provider: %+v %q", s.cfg, s.question)
	}
	all, _ := json.Marshal(s.results)
	for _, leak := range []string{"hunter2", "abcdefghijklmnop12345", "rahasia-b", "tenant B", idB[:20] + `","event_time`} {
		if strings.Contains(string(all), leak) {
			t.Errorf("hasil tool ke provider memuat %q", leak)
		}
	}
	for _, want := range []string{"web-1", "[REDACTED]", "event tidak ditemukan di tenant ini", "in_range", "203.0.113.0/24", "filter tidak valid", "tool tidak dikenal"} {
		if !strings.Contains(string(all), want) {
			t.Errorf("hasil tool tidak memuat %q: %s", want, all)
		}
	}
	if strings.Contains(string(all), "198.51.100.99\",\"type") {
		t.Errorf("IOC tenant B ikut terbaca")
	}
	convID := b["conversation_id"].(string)

	// Pertanyaan lanjutan membawa riwayat; percakapan hanya bisa dibaca pemiliknya.
	script("lanjutan")
	if code, b := h.do("POST", base+"/ask", "zz-api-sub-a", map[string]string{"conversation_id": convID, "question": "Lalu?"}); code != 200 || b["conversation_id"] != convID {
		t.Errorf("lanjutan: %d %v", code, b)
	}
	if hs := sessions[len(sessions)-1].history; len(hs) != 1 || hs[0].Question != "Ada login gagal hari ini?" {
		t.Errorf("riwayat: %v", hs)
	}
	if code, b := h.do("GET", base+"/conversations/"+convID, "zz-api-sub-a", nil); code != 200 || len(b["messages"].([]any)) != 2 {
		t.Errorf("baca percakapan: %d %v", code, b)
	}
	for _, sub := range []string{"zz-api-sub-v", "zz-api-sub-admin"} {
		if code, _ := h.do("GET", base+"/conversations/"+convID, sub, nil); code != 404 {
			t.Errorf("%s membaca percakapan orang lain: %d, mau 404", sub, code)
		}
		if code, _ := h.do("POST", base+"/ask", sub, map[string]string{"conversation_id": convID, "question": "intip"}); code != 404 {
			t.Errorf("%s melanjutkan percakapan orang lain: %d, mau 404", sub, code)
		}
	}

	// Kuota harian (3): pertanyaan keempat ditolak sebelum provider dipanggil.
	script("ketiga")
	if code, _ := h.do("POST", base+"/ask", "zz-api-sub-v", map[string]string{"question": "ketiga"}); code != 200 {
		t.Errorf("pertanyaan ketiga: %d", code)
	}
	before := len(sessions)
	if code, b := h.do("POST", base+"/ask", "zz-api-sub-a", map[string]string{"question": "keempat"}); code != 429 || b["error"] != "ai_quota" {
		t.Errorf("kuota: %d %v", code, b)
	}
	if len(sessions) != before {
		t.Error("provider dipanggil walau kuota habis")
	}

	// Audit mencatat pertanyaan dan tool beserta parameternya, tanpa API key.
	var detail string
	_ = h.owner.QueryRow(ctx, "SELECT detail::text FROM audit_log WHERE tenant_id = $1 AND action = 'ai.ask' ORDER BY id LIMIT 1", h.ta).Scan(&detail)
	if !strings.Contains(detail, "count_events") || !strings.Contains(detail, `"field": "hostname"`) || strings.Contains(detail, "sk-ant") {
		t.Errorf("audit ai.ask: %s", detail)
	}
	_ = h.owner.QueryRow(ctx, "SELECT detail::text FROM audit_log WHERE tenant_id = $1 AND action = 'ai.settings' ORDER BY id DESC LIMIT 1", h.ta).Scan(&detail)
	if strings.Contains(detail, "sk-ant") || !strings.Contains(detail, `"key_changed": true`) {
		t.Errorf("audit ai.settings: %s", detail)
	}

	// Nonaktifkan tanpa mengetik ulang key: key lama tetap, AI berhenti.
	if code, _ := h.do("PUT", base+"/settings", "zz-api-sub-admin", map[string]any{"enabled": false, "provider": "anthropic", "model": "claude-opus-5-5"}); code != 200 {
		t.Errorf("nonaktifkan: %d", code)
	}
	if code, _ := h.do("POST", base+"/ask", "zz-api-sub-a", map[string]string{"question": "masih?"}); code != 409 {
		t.Errorf("AI nonaktif: %d, mau 409", code)
	}
}

func TestAPIAIDetectModels(t *testing.T) {
	h := setupAPI(t)
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("Authorization")
		if gotKey != "Bearer sk-oa-1" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"},{"id":"gpt-5.5"},{"id":"text-embedding-3-small"}]}`))
	}))
	defer srv.Close()
	oldBase, oldClient := aigw.BaseURLs[aigw.OpenAI], aigw.HTTPClient
	aigw.BaseURLs[aigw.OpenAI], aigw.HTTPClient = srv.URL, srv.Client()
	t.Cleanup(func() { aigw.BaseURLs[aigw.OpenAI], aigw.HTTPClient = oldBase, oldClient })
	path := "/v1/tenants/" + h.ta + "/ai/models"

	if code, _ := h.do("POST", path, "zz-api-sub-a", map[string]string{"provider": "openai", "api_key": "sk-oa-1"}); code != 403 {
		t.Errorf("analyst deteksi model: %d, mau 403", code)
	}
	code, b := h.do("POST", path, "zz-api-sub-admin", map[string]string{"provider": "openai", "api_key": "sk-oa-1"})
	if code != 200 || b["recommended"] != "gpt-5.5" || len(b["models"].([]any)) != 2 {
		t.Fatalf("deteksi: %d %v", code, b)
	}
	if code, b := h.do("POST", path, "zz-api-sub-admin", map[string]string{"provider": "openai", "api_key": "salah"}); code != 400 || b["error"] != "ai_auth" {
		t.Errorf("key salah: %d %v", code, b)
	}
	if code, b := h.do("POST", path, "zz-api-sub-admin", map[string]string{"provider": "openai"}); code != 400 || b["error"] != "ai_key_required" {
		t.Errorf("tanpa key tersimpan: %d %v", code, b)
	}
	// Setelah disimpan, deteksi ulang memakai key tersimpan (tanpa dikirim lagi dari browser).
	if code, _ := h.do("PUT", "/v1/tenants/"+h.ta+"/ai/settings", "zz-api-sub-admin", map[string]any{"enabled": true, "provider": "openai", "model": "gpt-5.5", "api_key": "sk-oa-1"}); code != 200 {
		t.Fatalf("simpan: %d", code)
	}
	gotKey = ""
	if code, _ := h.do("POST", path, "zz-api-sub-admin", map[string]string{"provider": "openai"}); code != 200 || gotKey != "Bearer sk-oa-1" {
		t.Errorf("deteksi dengan key tersimpan: %d key=%q", code, gotKey)
	}
}

func TestRedact(t *testing.T) {
	in := `password=hunter2 "api_key": "AKIAABCDEFGHIJKLMNOP" token:abc123 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U ` +
		`-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY----- ip=203.0.113.7 user=root`
	out := redact(in)
	for _, leak := range []string{"hunter2", "AKIAABCDEFGHIJKLMNOP", "abc123", "eyJhbGci", "MIIabc"} {
		if strings.Contains(out, leak) {
			t.Errorf("redact masih memuat %q: %s", leak, out)
		}
	}
	for _, keep := range []string{"203.0.113.7", "user=root"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redact menghapus %q (dibutuhkan untuk investigasi): %s", keep, out)
		}
	}
}
