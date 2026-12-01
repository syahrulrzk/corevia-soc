package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"
)

// Threat intelligence: IOC per tenant (migrasi 015). Izin dan audit di PostgreSQL; pencocokan ke event di sini.

const (
	// IOC per query OpenSearch. Satu IOC = maks. 4 klausa (bool bernama + 3 kondisi); total klausa per query
	// harus di bawah indices.query.bool.max_clause_count (default 1024), kalau tidak shard gagal diam-diam.
	iocBatch       = 200
	iocMatchEvents = 25
)

var (
	hashPattern   = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$`)
	domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	iocTypes      = map[string]bool{"": true, "ip": true, "domain": true, "hash": true, "url": true}
	iocExpiry     = map[int]bool{0: true, 7: true, 30: true, 90: true, 365: true}
	refang        = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "[:]", ":", "[://]", "://", "hxxps://", "https://", "hxxp://", "http://")
)

// normalizeIOC mengembalikan (type, value kanonik). typ "" = deteksi otomatis.
func normalizeIOC(typ, raw string) (string, string, bool) {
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

// iocQuery: kueri OpenSearch untuk satu IOC. Field ip bertipe "ip" sehingga CIDR dicocokkan dengan term.
func iocQuery(typ, value string) map[string]any {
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

type ioc struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Value       string     `json:"value"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	Enabled     bool       `json:"enabled"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Expired     bool       `json:"expired"`
	CreatedBy   *string    `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *server) listIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	list := []ioc{}
	var writable bool
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id, i.type, i.value, i.severity, i.description, i.enabled, i.expires_at,
			coalesce(i.expires_at <= now(), false), app_display_name(i.created_by), i.created_at FROM iocs i WHERE i.tenant_id = app_tenant_id() ORDER BY i.created_at DESC, i.value`)
		if err != nil {
			return err
		}
		if list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ioc]); err != nil {
			return err
		}
		writable, err = canWrite(ctx, tx)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"iocs": list, "can_write": writable, "limit": 5000})
}

func (s *server) addIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	var in struct {
		Items []struct {
			Type        string `json:"type"`
			Value       string `json:"value"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
		} `json:"items"`
		ExpiresDays int `json:"expires_days"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || len(in.Items) == 0 || len(in.Items) > 1000 || !iocExpiry[in.ExpiresDays] {
		fail(w, errInvalid)
		return
	}
	type item struct {
		Type        string `json:"type"`
		Value       string `json:"value"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	}
	valid := make([]item, 0, len(in.Items))
	seen := map[string]bool{}
	invalidValues := []string{}
	invalidCount := 0
	for _, it := range in.Items {
		it.Description = strings.TrimSpace(it.Description)
		if !iocTypes[it.Type] || (it.Severity != "" && !severities[it.Severity]) || utf8.RuneCountInString(it.Description) > 500 || !utf8.ValidString(it.Description) {
			fail(w, errInvalid)
			return
		}
		typ, value, ok := normalizeIOC(it.Type, it.Value)
		if !ok {
			invalidCount++
			if len(invalidValues) < 20 {
				v := it.Value
				if len(v) > 100 {
					v = v[:100]
				}
				invalidValues = append(invalidValues, strings.ToValidUTF8(v, ""))
			}
			continue
		}
		if seen[typ+"|"+value] {
			continue
		}
		seen[typ+"|"+value] = true
		sev := it.Severity
		if sev == "" {
			sev = "high"
		}
		valid = append(valid, item{typ, value, sev, it.Description})
	}
	if len(valid) == 0 {
		reply(w, http.StatusBadRequest, map[string]any{"error": "invalid", "invalid": invalidValues, "invalid_count": invalidCount})
		return
	}
	var expires *time.Time
	if in.ExpiresDays > 0 {
		t := time.Now().Add(time.Duration(in.ExpiresDays) * 24 * time.Hour)
		expires = &t
	}
	payload, _ := json.Marshal(valid)
	var added int
	err := s.tenantTx(ctx, u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		return pgError(tx.QueryRow(ctx, "SELECT app_add_iocs($1, $2)", payload, expires).Scan(&added))
	})
	if err != nil {
		fail(w, err)
		return
	}
	// duplicates: sudah ada di tenant atau berulang dalam kiriman ini.
	reply(w, http.StatusOK, map[string]any{"added": added, "duplicates": len(in.Items) - invalidCount - added,
		"invalid": invalidValues, "invalid_count": invalidCount})
}

func (s *server) setIOCEnabled(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_set_ioc_enabled($1, $2)", id, in.Enabled)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) deleteIOC(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		fail(w, errNotFound)
		return
	}
	err := s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), "SELECT app_delete_ioc($1)", id)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

type iocMatch struct {
	IOCID    string `json:"ioc_id"`
	Hits     int    `json:"hits"`
	LastSeen int64  `json:"last_seen"`
}

// matchIOCs: IOC aktif (belum kedaluwarsa) dicocokkan ke event tenant pada rentang waktu.
func (s *server) matchIOCs(w http.ResponseWriter, r *http.Request, u user) {
	ctx := r.Context()
	rng := r.URL.Query().Get("range")
	if _, ok := ranges[rng]; !ok || rng == "1h" {
		fail(w, errInvalid)
		return
	}
	tenantID := r.PathValue("tenant")
	var list []activeIOC
	err := s.tenantTx(ctx, u, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, type, value FROM iocs WHERE tenant_id = app_tenant_id() AND enabled
			AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a activeIOC
			if err := rows.Scan(&a.id, &a.typ, &a.value); err != nil {
				return err
			}
			list = append(list, a)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}

	now := time.Now()
	timeFilter := map[string]any{"range": map[string]any{"event_time": map[string]any{"gte": now.Add(-ranges[rng]).UnixMilli(), "lte": now.UnixMilli()}}}
	// Batch berjalan paralel (maks. 4) agar 5.000 IOC tetap selesai dalam batas waktu web.
	results := make([]iocBatchResult, (len(list)+iocBatch-1)/iocBatch)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i := range results {
		batch := list[i*iocBatch : min((i+1)*iocBatch, len(list))]
		g.Go(func() (err error) {
			results[i], err = s.matchBatch(gctx, tenantID, timeFilter, batch)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		log.Printf("ioc match: %v", err)
		reply(w, http.StatusBadGateway, map[string]string{"error": "search_failed"})
		return
	}
	matches, events, total := []iocMatch{}, []matchedEvent{}, 0
	for _, r := range results {
		matches = append(matches, r.matches...)
		events = append(events, r.events...)
		total += r.total
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Hits > matches[j].Hits })
	sort.SliceStable(events, func(i, j int) bool { return events[i].at > events[j].at })
	if len(events) > iocMatchEvents {
		events = events[:iocMatchEvents]
	}
	reply(w, http.StatusOK, map[string]any{"range": rng, "checked": len(list), "matches": matches, "events": events,
		"matched_events": total, "approximate": len(list) > iocBatch})
}

type activeIOC struct{ id, typ, value string }

type matchedEvent struct {
	Source json.RawMessage `json:"event"`
	IOCIDs []string        `json:"ioc_ids"`
	at     float64
}

type iocBatchResult struct {
	matches []iocMatch
	events  []matchedEvent
	total   int
}

// matchBatch: satu query untuk maks. iocBatch IOC. Named query memberi tahu IOC mana yang cocok per event,
// filters agg menghitung jumlah event dan waktu terakhir per IOC.
func (s *server) matchBatch(ctx context.Context, tenantID string, timeFilter map[string]any, batch []activeIOC) (iocBatchResult, error) {
	named := make(map[string]any, len(batch))
	should := make([]any, 0, len(batch))
	for _, a := range batch {
		q := iocQuery(a.typ, a.value)
		named[a.id] = q
		should = append(should, map[string]any{"bool": map[string]any{"should": q["bool"].(map[string]any)["should"], "minimum_should_match": 1, "_name": a.id}})
	}
	raw, err := s.osRaw(ctx, tenantID, map[string]any{
		"size": iocMatchEvents, "timeout": "8s", "track_total_hits": true, "sort": []any{map[string]string{"event_time": "desc"}},
		"_source": map[string]any{"excludes": []string{"raw_event"}},
		"query":   map[string]any{"bool": map[string]any{"filter": []any{timeFilter}, "should": should, "minimum_should_match": 1}},
		"aggs":    map[string]any{"m": map[string]any{"filters": map[string]any{"filters": named}, "aggs": map[string]any{"last": map[string]any{"max": map[string]string{"field": "event_time"}}}}},
	})
	if err != nil {
		return iocBatchResult{}, err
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
		return iocBatchResult{}, err
	}
	if out.Shards.Failed > 0 { // hasil parsial akan terlihat seperti "tidak ada match"
		return iocBatchResult{}, fmt.Errorf("%d shard gagal", out.Shards.Failed)
	}
	res := iocBatchResult{total: out.Hits.Total.Value}
	for id, b := range out.Aggregations.M.Buckets {
		if b.DocCount > 0 {
			m := iocMatch{IOCID: id, Hits: b.DocCount}
			if b.Last.Value != nil {
				m.LastSeen = int64(*b.Last.Value)
			}
			res.matches = append(res.matches, m)
		}
	}
	for _, h := range out.Hits.Hits {
		e := matchedEvent{Source: h.Source, IOCIDs: h.Matched}
		if len(h.Sort) > 0 {
			e.at = h.Sort[0]
		}
		res.events = append(res.events, e)
	}
	return res, nil
}
