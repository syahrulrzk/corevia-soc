package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var alert = Alert{ID: "a1", Tenant: "PT <Contoh>", Rule: "Brute force", Severity: "high", Title: "Brute force: source_ip 203.0.113.7",
	Group: "203.0.113.7", EventCount: 12, FirstSeen: time.Now(), LastSeen: time.Now(), URL: "https://soc.example/alerts"}

func withClient(t *testing.T, srv *httptest.Server) {
	old := HTTPClient
	HTTPClient = srv.Client()
	t.Cleanup(func() { HTTPClient = old })
}

func TestWebhookSigned(t *testing.T) {
	var got map[string]any
	var sig, ts string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		sig, ts = r.Header.Get("X-Corevia-Signature"), r.Header.Get("X-Corevia-Timestamp")
		m := hmac.New(sha256.New, []byte("rahasia"))
		m.Write([]byte(ts + "."))
		m.Write(body)
		if sig != "sha256="+hex.EncodeToString(m.Sum(nil)) {
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	withClient(t, srv)
	if err := Send(context.Background(), "webhook", srv.URL, []byte("rahasia"), alert); err != nil {
		t.Fatalf("webhook: %v", err)
	}
	if got["event"] != "alert.created" || !strings.Contains(got["text"].(string), "203.0.113.7") || got["alert"].(map[string]any)["severity"] != "high" {
		t.Errorf("payload: %v", got)
	}
	if err := Send(context.Background(), "webhook", srv.URL, []byte("salah"), alert); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("signature salah tidak terdeteksi: %v", err)
	}
}

func TestTelegram(t *testing.T) {
	token := "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-ab"
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/bot"+token+"/sendMessage" {
			_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
			return
		}
		if body["chat_id"] == "-100999" {
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	withClient(t, srv)
	old := TelegramBase
	TelegramBase = srv.URL
	defer func() { TelegramBase = old }()

	if err := Send(context.Background(), "telegram", "-100123", []byte(token), alert); err != nil {
		t.Fatalf("telegram: %v", err)
	}
	// Isi pesan di-escape untuk parse_mode HTML (nama tenant bisa memuat < >).
	if body["parse_mode"] != "HTML" || !strings.Contains(body["text"].(string), "PT &lt;Contoh&gt;") {
		t.Errorf("pesan: %v", body)
	}
	err := Send(context.Background(), "telegram", "-100999", []byte(token), alert)
	if err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Errorf("chat salah: %v", err)
	}
	// Server mati: error transport tidak boleh memuat URL (yang berisi token bot).
	srv.Close()
	err = Send(context.Background(), "telegram", "-100123", []byte(token), alert)
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "AAEh") {
		t.Errorf("error membocorkan token: %v", err)
	}
	if CheckTelegram("abc", "") == nil || CheckTelegram("-100123", "bukan-token") == nil || CheckTelegram("@saluran_soc", token) != nil {
		t.Error("validasi Telegram salah")
	}
}

func TestBlocksInternal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	// Klien bawaan (netguard): webhook ke loopback (OpenSearch, PostgreSQL lokal) ditolak.
	if err := Send(context.Background(), "webhook", srv.URL, nil, alert); err == nil {
		t.Fatal("webhook ke loopback tidak diblokir")
	}
	for _, bad := range []string{"ftp://x", "http://u:p@x.example/", "not a url"} {
		if _, err := CheckWebhook(bad); err == nil {
			t.Errorf("CheckWebhook(%q) diterima", bad)
		}
	}
}
