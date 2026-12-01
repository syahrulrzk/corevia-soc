// Package iocmatch menormalkan indikator (IOC) dan mencocokkannya ke event di OpenSearch.
// Dipakai core-api (halaman Threat Intel, AI) dan worker (deteksi otomatis). Pemanggil wajib
// memberi fungsi pencarian yang sudah terkunci ke index dan tenant_id satu tenant.
package iocmatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"
)

// Batch: IOC per query. Satu IOC = maks. 4 klausa (bool bernama + 3 kondisi); total klausa per query harus
// di bawah indices.query.bool.max_clause_count (default 1024), kalau tidak shard gagal diam-diam.
const Batch = 200

var (
	hashPattern   = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$`)
	domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	refang        = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "[:]", ":", "[://]", "://", "hxxps://", "https://", "hxxp://", "http://")
)

// Normalize mengembalikan (type, value kanonik). typ "" = deteksi otomatis. Format defang diterima.
func Normalize(typ, raw string) (string, string, bool) {
	v := strings.TrimSpace(refang.Replace(strings.TrimSpace(raw)))
	if v == "" || !utf8.ValidString(v) || len(v) > 500 {
		return "", "", false
	}
	lower := strings.ToLower(v)
	try := func(t string) (string, bool) {
		switch t {
		case "ip":
			if p, err := netip.ParsePrefix(v); err == nil {
				p = p.Masked()
				if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) || p.Addr().IsUnspecified() {
					return "", false // terlalu luas: akan mencocokkan hampir semua log
				}
				if p.IsSingleIP() {
					return p.Addr().String(), true
				}
				return p.String(), true
			}
			if a, err := netip.ParseAddr(v); err == nil && !a.IsUnspecified() && a.Zone() == "" {
				return a.Unmap().String(), true
			}
		case "hash":
			if hashPattern.MatchString(lower) {
				return lower, true
			}
		case "url":
			u, err := url.Parse(v)
			if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				return v, true
			}
		case "domain":
			d := strings.TrimSuffix(lower, ".")
			if len(d) <= 253 && domainPattern.MatchString(d) {
				return d, true
			}
		}
		return "", false
	}
	if typ != "" {
		out, ok := try(typ)
		return typ, out, ok
	}
	for _, t := range []string{"ip", "hash", "url", "domain"} {
		if out, ok := try(t); ok {
			return t, out, true
		}
	}
	return "", "", false
}

// Query: kueri OpenSearch untuk satu IOC. Field ip bertipe "ip" sehingga CIDR dicocokkan dengan term.
func Query(typ, value string) map[string]any {
	phrase := func(field string) map[string]any {
		return map[string]any{"match_phrase": map[string]any{field: value}}
	}
	var should []any
	switch typ {
	case "ip":
		should = []any{map[string]any{"term": map[string]string{"source_ip": value}}, map[string]any{"term": map[string]string{"destination_ip": value}}}
	case "domain":
		should = []any{map[string]any{"term": map[string]string{"hostname": value}}, phrase("raw_event"), phrase("message")}
	default: // hash, url
		should = []any{phrase("raw_event"), phrase("message")}
	}
	return map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
}

type IOC struct{ ID, Type, Value string }

type Match struct {
	IOCID    string `json:"ioc_id"`
	Hits     int    `json:"hits"`
	LastSeen int64  `json:"last_seen"`
}

type Event struct {
	Source json.RawMessage `json:"event"`
	IOCIDs []string        `json:"ioc_ids"`
	At     float64         `json:"-"`
}

type Result struct {
	Matches []Match
	Events  []Event // terbaru dulu, maks. eventLimit
	Total   int     // jumlah event cocok (dijumlah per batch: perkiraan jika > Batch IOC)
}

// Searcher menjalankan body query untuk SATU tenant (index dan filter tenant_id sudah dipasang pemanggil).
type Searcher func(ctx context.Context, body map[string]any) ([]byte, error)

// Run mencocokkan semua IOC ke event pada [from, to]. Batch berjalan paralel (maks. 4).
func Run(ctx context.Context, search Searcher, iocs []IOC, from, to time.Time, eventLimit int) (Result, error) {
	timeFilter := map[string]any{"range": map[string]any{"event_time": map[string]any{"gte": from.UnixMilli(), "lte": to.UnixMilli()}}}
	results := make([]Result, (len(iocs)+Batch-1)/Batch)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i := range results {
		batch := iocs[i*Batch : min((i+1)*Batch, len(iocs))]
		g.Go(func() (err error) {
			results[i], err = runBatch(gctx, search, timeFilter, batch, eventLimit)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return Result{}, err
	}
	out := Result{Matches: []Match{}, Events: []Event{}}
	for _, r := range results {
		out.Matches = append(out.Matches, r.Matches...)
		out.Events = append(out.Events, r.Events...)
		out.Total += r.Total
	}
	sort.Slice(out.Matches, func(i, j int) bool { return out.Matches[i].Hits > out.Matches[j].Hits })
	sort.SliceStable(out.Events, func(i, j int) bool { return out.Events[i].At > out.Events[j].At })
	if len(out.Events) > eventLimit {
		out.Events = out.Events[:eventLimit]
	}
	return out, nil
}

// runBatch: named query memberi tahu IOC mana yang cocok per event; filters agg menghitung jumlah event
// dan waktu terakhir per IOC.
func runBatch(ctx context.Context, search Searcher, timeFilter map[string]any, batch []IOC, eventLimit int) (Result, error) {
	named := make(map[string]any, len(batch))
	should := make([]any, 0, len(batch))
	for _, a := range batch {
		q := Query(a.Type, a.Value)
		named[a.ID] = q
		should = append(should, map[string]any{"bool": map[string]any{"should": q["bool"].(map[string]any)["should"], "minimum_should_match": 1, "_name": a.ID}})
	}
	raw, err := search(ctx, map[string]any{
		"size": eventLimit, "timeout": "8s", "track_total_hits": true, "sort": []any{map[string]string{"event_time": "desc"}},
		"_source": map[string]any{"excludes": []string{"raw_event"}},
		"query":   map[string]any{"bool": map[string]any{"filter": []any{timeFilter}, "should": should, "minimum_should_match": 1}},
		"aggs":    map[string]any{"m": map[string]any{"filters": map[string]any{"filters": named}, "aggs": map[string]any{"last": map[string]any{"max": map[string]string{"field": "event_time"}}}}},
	})
	if err != nil {
		return Result{}, err
	}
	var out struct {
		Shards struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
			Hits []struct {
				Source  json.RawMessage `json:"_source"`
				Matched []string        `json:"matched_queries"`
				Sort    []float64       `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
		Aggregations struct {
			M struct {
				Buckets map[string]struct {
					DocCount int `json:"doc_count"`
					Last     struct {
						Value *float64 `json:"value"`
					} `json:"last"`
				} `json:"buckets"`
			} `json:"m"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Result{}, err
	}
	if out.Shards.Failed > 0 { // hasil parsial akan terlihat seperti "tidak ada match"
		return Result{}, fmt.Errorf("%d shard gagal", out.Shards.Failed)
	}
	res := Result{Total: out.Hits.Total.Value}
	for id, b := range out.Aggregations.M.Buckets {
		if b.DocCount > 0 {
			m := Match{IOCID: id, Hits: b.DocCount}
			if b.Last.Value != nil {
				m.LastSeen = int64(*b.Last.Value)
			}
			res.Matches = append(res.Matches, m)
		}
	}
	for _, h := range out.Hits.Hits {
		e := Event{Source: h.Source, IOCIDs: h.Matched}
		if len(h.Sort) > 0 {
			e.At = h.Sort[0]
		}
		res.Events = append(res.Events, e)
	}
	return res, nil
}
