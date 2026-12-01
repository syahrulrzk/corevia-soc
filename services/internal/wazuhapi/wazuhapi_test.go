package wazuhapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// fakeManager meniru Wazuh API: basic auth -> JWT, lalu /agents dengan paginasi dan filter grup.
func fakeManager(t *testing.T, total int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			if u, p, ok := r.BasicAuth(); !ok || u != "reader" || p != "s3cret" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"token":"jwt-1"}}`))
		case "/agents":
			if r.Header.Get("Authorization") != "Bearer jwt-1" {
				w.WriteHeader(401)
				return
			}
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			group := r.URL.Query().Get("group")
			var items []map[string]any
			all := []map[string]any{{"id": "000", "name": "manager", "status": "active", "group": []string{}}}
			for i := 1; i <= total; i++ {
				g := "tenant-a"
				if i%2 == 0 {
					g = "tenant-b"
				}
				all = append(all, map[string]any{"id": fmt.Sprintf("%03d", i), "name": fmt.Sprintf("host-%d", i), "ip": "10.0.0.1",
					"status": "active", "group": []string{g}, "os": map[string]string{"name": "Ubuntu", "version": "24.04"},
					"lastKeepAlive": "2026-12-01T01:00:00Z", "dateAdd": "9999-12-31T23:59:59Z"})
			}
			var filtered []map[string]any
			for _, a := range all {
				if group == "" || strings.Contains(fmt.Sprint(a["group"]), group) {
					filtered = append(filtered, a)
				}
			}
			for i := offset; i < len(filtered) && i < offset+limit; i++ {
				items = append(items, filtered[i])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"affected_items": items, "total_affected_items": len(filtered)}})
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestAgentsPaginationAndGroup(t *testing.T) {
	srv := fakeManager(t, 1203)
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, Username: "reader", Password: "s3cret"})
	if err := c.Authenticate(context.Background()); err != nil {
		t.Fatal(err)
	}
	all, err := c.Agents(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1203 {
		t.Fatalf("agent = %d, mau 1203 (tanpa manager 000)", len(all))
	}
	if all[0].ID != "001" || all[0].OSName != "Ubuntu" || all[0].LastKeepAlive == "" || all[0].RegisteredAt != "" {
		t.Fatalf("agent pertama = %+v", all[0])
	}
	a, err := c.Agents(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 602 {
		t.Fatalf("grup tenant-a = %d, mau 602", len(a))
	}
}

func TestBadCredentials(t *testing.T) {
	srv := fakeManager(t, 1)
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, Username: "reader", Password: "salah"})
	if err := c.Authenticate(context.Background()); err == nil || !strings.Contains(err.Error(), "kredensial") {
		t.Fatalf("err = %v", err)
	}
}

// Server uji httptest berjalan di 127.0.0.1; loopback hanya diizinkan di tes.
func TestMain(m *testing.M) {
	_ = os.Setenv("WAZUH_ALLOW_LOOPBACK", "1")
	os.Exit(m.Run())
}
