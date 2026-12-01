// Package wazuhpull membaca alert dari Wazuh Indexer secara berurutan dengan search_after.
package wazuhpull

import (
	"bytes"
	"context"
	"corevia/services/internal/netguard"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Settle: alert yang lebih baru dari ini belum dibaca, memberi waktu indexer menyelesaikan refresh
// supaya alert yang terlambat masuk tidak terlewat oleh search_after.
const Settle = 30 * time.Second

const maxResponse = 32 << 20

type Source struct {
	URL, Username, Password, IndexPattern string
	CAPEM                                 string
	Insecure                              bool
}

type Hit struct {
	Raw  json.RawMessage
	Sort json.RawMessage
	Time time.Time
}

type Client struct{ http *http.Client }

func NewClient(src Source) (*Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if src.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(src.CAPEM)) {
			return nil, errors.New("ca_pem tidak valid")
		}
		cfg.RootCAs = pool
	}
	cfg.InsecureSkipVerify = src.Insecure
	tr := &http.Transport{TLSClientConfig: cfg, Proxy: nil, ResponseHeaderTimeout: 20 * time.Second,
		DialContext: netguard.DialContext(netguard.AllowLoopback())} // URL dari user: alamat internal diblokir
	return &Client{http: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		// Indexer tidak boleh mengalihkan kredensial ke host lain.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Window: rentang alert yang dibaca. Live = maju (asc) dari From sampai now-Settle.
// Backfill = mundur (desc) dari Until (eksklusif) sampai From.
type Window struct {
	From, Until time.Time // zero = tanpa batas
	Desc        bool      // backfill
}

// Live: dari liveFrom sampai now-Settle. Alert yang lebih baru dari Settle ditunda supaya yang terlambat tidak terlewat.
func Live(liveFrom, now time.Time) Window { return Window{From: liveFrom, Until: now.Add(-Settle)} }

// Backfill: mundur dari liveFrom (eksklusif) sampai floor.
func Backfill(floor, liveFrom time.Time) Window {
	return Window{From: floor, Until: liveFrom, Desc: true}
}

func filter(w Window, agentIDs []string) map[string]any {
	r := map[string]any{}
	if !w.From.IsZero() {
		r["gte"] = w.From.UTC().Format(time.RFC3339Nano)
	}
	if !w.Until.IsZero() {
		key := "lte"
		if w.Desc {
			key = "lt" // batas live_from milik tarikan live
		}
		r[key] = w.Until.UTC().Format(time.RFC3339Nano)
	}
	f := []any{map[string]any{"range": map[string]any{"timestamp": r}}}
	if agentIDs != nil {
		f = append(f, map[string]any{"terms": map[string]any{"agent.id": agentIDs}})
	}
	return map[string]any{"bool": map[string]any{"filter": f}}
}

// Query: urut timestamp lalu id (tie-breaker), lanjut dari cursor (search_after).
// agentIDs nil = semua agent; slice kosong tidak boleh dipakai (pemanggil harus melewati sumber itu).
func Query(cursor json.RawMessage, w Window, size int, agentIDs []string) ([]byte, error) {
	if agentIDs != nil && len(agentIDs) == 0 {
		return nil, errors.New("mapping tanpa agent")
	}
	order := "asc"
	if w.Desc {
		order = "desc"
	}
	body := map[string]any{
		"size":             size,
		"track_total_hits": false,
		"sort":             []any{map[string]string{"timestamp": order}, map[string]any{"id": map[string]string{"order": order, "unmapped_type": "keyword"}}},
		"query":            filter(w, agentIDs),
	}
	if len(cursor) > 0 && string(cursor) != "null" {
		var after []any
		if err := json.Unmarshal(cursor, &after); err != nil || len(after) != 2 {
			return nil, errors.New("checkpoint tidak valid")
		}
		body["search_after"] = after
	}
	return json.Marshal(body)
}

func (c *Client) search(ctx context.Context, src Source, q []byte) ([]byte, error) {
	url := src.URL + "/" + src.IndexPattern + "/_search?ignore_unavailable=true&allow_no_indices=true"
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(src.Username, src.Password)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("indexer tidak terjangkau: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("indexer menolak kredensial (status %d)", res.StatusCode)
	case res.StatusCode >= 300:
		return nil, fmt.Errorf("indexer status %d", res.StatusCode)
	}
	return data, nil
}

// Probe untuk tes koneksi: jumlah alert yang cocok dengan mapping dan waktu alert terbaru.
func (c *Client) Probe(ctx context.Context, src Source, agentIDs []string) (total int, latest *time.Time, err error) {
	if agentIDs != nil && len(agentIDs) == 0 {
		return 0, nil, nil
	}
	q, _ := json.Marshal(map[string]any{"size": 0, "track_total_hits": true, "query": filter(Window{}, agentIDs),
		"aggs": map[string]any{"latest": map[string]any{"max": map[string]string{"field": "timestamp"}}}})
	data, err := c.search(ctx, src, q)
	if err != nil {
		return 0, nil, err
	}
	var out struct {
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
		} `json:"hits"`
		Aggs struct {
			Latest struct {
				Value *float64 `json:"value"`
			} `json:"latest"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return 0, nil, errors.New("respons indexer tidak terbaca")
	}
	if out.Aggs.Latest.Value != nil {
		t := time.UnixMilli(int64(*out.Aggs.Latest.Value)).UTC()
		latest = &t
	}
	return out.Hits.Total.Value, latest, nil
}

func (c *Client) Page(ctx context.Context, src Source, cursor json.RawMessage, w Window, size int, agentIDs []string) ([]Hit, error) {
	q, err := Query(cursor, w, size, agentIDs)
	if err != nil {
		return nil, err
	}
	data, err := c.search(ctx, src, q)
	if err != nil {
		return nil, err
	}
	var out struct {
		TimedOut bool `json:"timed_out"`
		Shards   struct {
			Total, Failed int
			Failures      []struct {
				Index  string `json:"index"`
				Reason struct {
					Type   string `json:"type"`
					Reason string `json:"reason"`
				} `json:"reason"`
			} `json:"failures"`
		} `json:"_shards"`
		Hits struct {
			Hits []struct {
				Source json.RawMessage `json:"_source"`
				Sort   json.RawMessage `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("respons indexer tidak terbaca")
	}
	// Hasil sebagian (shard gagal/timeout) tidak boleh dianggap "data habis": cursor bisa melompati alert.
	if out.TimedOut || out.Shards.Failed > 0 {
		detail := ""
		if len(out.Shards.Failures) > 0 {
			f := out.Shards.Failures[0]
			detail = fmt.Sprintf(": %s %s %.200s", f.Index, f.Reason.Type, f.Reason.Reason)
		}
		return nil, fmt.Errorf("indexer mengembalikan hasil sebagian (shard gagal %d/%d, timeout=%v)%s", out.Shards.Failed, out.Shards.Total, out.TimedOut, detail)
	}
	hits := make([]Hit, 0, len(out.Hits.Hits))
	for _, h := range out.Hits.Hits {
		var sort []json.RawMessage
		if json.Unmarshal(h.Sort, &sort) != nil || len(sort) != 2 {
			return nil, errors.New("respons indexer tanpa nilai sort")
		}
		var ms float64
		_ = json.Unmarshal(sort[0], &ms)
		hits = append(hits, Hit{Raw: h.Source, Sort: h.Sort, Time: time.UnixMilli(int64(ms)).UTC()})
	}
	return hits, nil
}
