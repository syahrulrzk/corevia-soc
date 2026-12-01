package wazuhpull

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestQuery(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	live := Live(now.Add(-time.Hour), now)
	q, err := Query(json.RawMessage(`[1764583200000,"a1"]`), live, 100, []string{"001", "007"})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	_ = json.Unmarshal(q, &body)
	if after, _ := body["search_after"].([]any); len(after) != 2 || after[1] != "a1" {
		t.Fatalf("search_after = %v", body["search_after"])
	}
	for _, want := range []string{`"gte":"2026-12-01T09:00:00Z"`, `"lte":"2026-12-01T09:59:30Z"`, `"timestamp":"asc"`, `"terms":{"agent.id":["001","007"]}`} {
		if !strings.Contains(string(q), want) {
			t.Fatalf("live tanpa %s: %s", want, q)
		}
	}
	back, _ := Query(nil, Backfill(now.AddDate(0, 0, -7), now.Add(-time.Hour)), 10, nil)
	for _, want := range []string{`"gte":"2026-11-24T10:00:00Z"`, `"lt":"2026-12-01T09:00:00Z"`, `"timestamp":"desc"`} {
		if !strings.Contains(string(back), want) {
			t.Fatalf("backfill tanpa %s: %s", want, back)
		}
	}
	if strings.Contains(string(back), "search_after") || strings.Contains(string(back), "agent.id") {
		t.Fatal("tanpa cursor/mapping tidak boleh ada search_after atau filter agent")
	}
	if _, err := Query(nil, live, 10, []string{}); err == nil {
		t.Fatal("mapping tanpa agent tidak boleh menarik semua alert")
	}
	if _, err := Query(json.RawMessage(`{"x":1}`), live, 10, nil); err == nil {
		t.Fatal("checkpoint rusak harus ditolak")
	}
}

func TestPage(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		gotAuth, gotPath = u+":"+p, r.URL.Path
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"hits":{"hits":[{"_source":{"id":"a1","timestamp":"2026-12-01T09:00:00.000+0000"},"sort":[1796115600000,"a1"]}]}}`))
	}))
	defer srv.Close()
	src := Source{URL: srv.URL, Username: "u", Password: "p", IndexPattern: "wazuh-alerts-*"}
	c, _ := NewClient(src)
	hits, err := c.Page(context.Background(), src, nil, Live(time.Time{}, time.Now()), 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "u:p" || gotPath != "/wazuh-alerts-*/_search" {
		t.Fatalf("auth=%q path=%q", gotAuth, gotPath)
	}
	if len(hits) != 1 || !hits[0].Time.Equal(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)) || string(hits[0].Sort) != `[1796115600000,"a1"]` {
		t.Fatalf("hits = %+v", hits)
	}
}

func TestPageErrors(t *testing.T) {
	for status, want := range map[int]string{401: "kredensial", 500: "status 500"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		src := Source{URL: srv.URL, IndexPattern: "x"}
		c, _ := NewClient(src)
		if _, err := c.Page(context.Background(), src, nil, Live(time.Time{}, time.Now()), 1, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("status %d: err = %v", status, err)
		}
		srv.Close()
	}
}

func TestNoRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			t.Error("kredensial terkirim ke host hasil redirect")
		}
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	src := Source{URL: srv.URL, Username: "u", Password: "p", IndexPattern: "x"}
	c, _ := NewClient(src)
	if _, err := c.Page(context.Background(), src, nil, Live(time.Time{}, time.Now()), 1, nil); err == nil {
		t.Fatal("redirect harus menjadi error")
	}
}

// Server uji httptest berjalan di 127.0.0.1; loopback hanya diizinkan di tes.
func TestMain(m *testing.M) {
	_ = os.Setenv("WAZUH_ALLOW_LOOPBACK", "1")
	os.Exit(m.Run())
}

func TestPartialResultIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"timed_out":false,"_shards":{"total":3,"failed":1,"failures":[{"index":"wazuh-alerts-4.x-2026.11.30","reason":{"type":"x","reason":"y"}}]},"hits":{"hits":[]}}`))
	}))
	defer srv.Close()
	src := Source{URL: srv.URL, IndexPattern: "x"}
	c, _ := NewClient(src)
	if _, err := c.Page(context.Background(), src, nil, Live(time.Time{}, time.Now()), 10, nil); err == nil || !strings.Contains(err.Error(), "hasil sebagian") {
		t.Fatalf("err = %v", err)
	}
}
