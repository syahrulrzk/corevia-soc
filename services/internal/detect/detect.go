// Package detect mengevaluasi aturan deteksi terhadap event di OpenSearch (satu tenant per Searcher).
// Dipakai worker (tiap menit) dan core-api (validasi + uji aturan dari UI).
package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"corevia/services/internal/iocmatch"
	"corevia/services/internal/querytext"
)

// Filters: filter event untuk aturan threshold (sama dengan filter Log Explorer).
type Filters struct {
	Q        string `json:"q,omitempty"`
	Severity string `json:"severity,omitempty"`
	Source   string `json:"source,omitempty"`
	Host     string `json:"host,omitempty"`
	IP       string `json:"ip,omitempty"`
	Category string `json:"category,omitempty"`
	Tactic   string `json:"tactic,omitempty"`
}

var (
	Severities = []string{"low", "medium", "high", "critical"}
	GroupBy    = map[string]bool{"": true, "source_ip": true, "destination_ip": true, "hostname": true, "source_name": true, "event_category": true, "mitre_tactic": true}
)

func SeverityRank(s string) int {
	for i, x := range Severities {
		if x == s {
			return i
		}
	}
	return -1
}

func (f *Filters) Validate() error {
	for _, v := range []*string{&f.Q, &f.Severity, &f.Source, &f.Host, &f.IP, &f.Category, &f.Tactic} {
		*v = strings.TrimSpace(*v)
		if !utf8.ValidString(*v) || utf8.RuneCountInString(*v) > 300 {
			return errors.New("filter terlalu panjang")
		}
	}
	if f.Severity != "" && SeverityRank(f.Severity) < 0 {
		return errors.New("severity filter tidak valid")
	}
	if f.IP != "" && net.ParseIP(f.IP) == nil {
		return errors.New("ip filter tidak valid")
	}
	return nil
}

func (f Filters) clauses() []any {
	var out []any
	for field, v := range map[string]string{"severity": f.Severity, "source_name": f.Source, "hostname": f.Host, "source_ip": f.IP,
		"event_category": f.Category, "mitre_tactic": f.Tactic} {
		if v != "" {
			out = append(out, map[string]any{"term": map[string]string{field: v}})
		}
	}
	if f.Q != "" {
		// Operator terbatas seperti Log Explorer: tanpa wildcard/regex/fuzzy.
		out = append(out, map[string]any{"simple_query_string": map[string]any{"query": querytext.Simple(f.Q), "fields": []string{"message", "raw_event"},
			"default_operator": "and", "flags": "AND|OR|NOT|PHRASE|PRECEDENCE"}})
	}
	return out
}

type Rule struct {
	ID        string
	Name      string
	Kind      string // threshold | ioc
	Severity  string
	Filters   Filters
	GroupBy   string
	Threshold int
	Window    time.Duration
}

// Finding: satu grup yang memenuhi aturan pada jendela waktu ini.
type Finding struct {
	Group     string
	Severity  string
	Title     string
	Count     int
	FirstSeen time.Time
	LastSeen  time.Time
	EventIDs  []string
}

type Searcher = iocmatch.Searcher

// IOCSource memberi IOC aktif tenant (hanya dipakai aturan ioc).
type IOCSource func(ctx context.Context) ([]IOCEntry, error)

type IOCEntry struct {
	iocmatch.IOC
	Severity string
}

const maxGroups = 50

func ms(v *float64) time.Time {
	if v == nil {
		return time.Time{}
	}
	return time.UnixMilli(int64(*v)).UTC()
}

// Evaluate menjalankan satu aturan pada [now-window, now].
func Evaluate(ctx context.Context, search Searcher, iocs IOCSource, r Rule, now time.Time) ([]Finding, error) {
	from := now.Add(-r.Window)
	switch r.Kind {
	case "threshold":
		return threshold(ctx, search, r, from, now)
	case "ioc":
		return iocRule(ctx, search, iocs, r, from, now)
	}
	return nil, fmt.Errorf("jenis aturan tidak dikenal: %q", r.Kind)
}

func threshold(ctx context.Context, search Searcher, r Rule, from, to time.Time) ([]Finding, error) {
	filter := append([]any{map[string]any{"range": map[string]any{"event_time": map[string]any{"gte": from.UnixMilli(), "lte": to.UnixMilli()}}}}, r.Filters.clauses()...)
	window := map[string]any{"first": map[string]any{"min": map[string]string{"field": "event_time"}}, "last": map[string]any{"max": map[string]string{"field": "event_time"}},
		"ids": map[string]any{"top_hits": map[string]any{"size": 5, "sort": []any{map[string]string{"event_time": "desc"}}, "_source": []string{"event_id"}}}}
	body := map[string]any{"size": 0, "timeout": "10s", "track_total_hits": true, "query": map[string]any{"bool": map[string]any{"filter": filter}}}
	if r.GroupBy != "" {
		body["aggs"] = map[string]any{"g": map[string]any{"terms": map[string]any{"field": r.GroupBy, "size": maxGroups, "min_doc_count": r.Threshold}, "aggs": window}}
	} else {
		body["aggs"] = window
	}
	raw, err := search(ctx, body)
	if err != nil {
		return nil, err
	}
	type bucketAggs struct {
		DocCount int `json:"doc_count"`
		First    struct {
			Value *float64 `json:"value"`
		} `json:"first"`
		Last struct {
			Value *float64 `json:"value"`
		} `json:"last"`
		IDs struct {
			Hits struct {
				Hits []struct {
					Source struct {
						EventID string `json:"event_id"`
					} `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		} `json:"ids"`
	}
	var out struct {
		Shards struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
		} `json:"hits"`
		Aggregations struct {
			bucketAggs
			G struct {
				Buckets []struct {
					Key any `json:"key"`
					bucketAggs
				} `json:"buckets"`
			} `json:"g"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.Shards.Failed > 0 { // hasil parsial jangan dianggap "tidak ada kejadian"
		return nil, fmt.Errorf("%d shard gagal", out.Shards.Failed)
	}
	mins := int(r.Window.Minutes())
	finding := func(group string, count int, b bucketAggs) Finding {
		f := Finding{Group: group, Severity: r.Severity, Count: count, FirstSeen: ms(b.First.Value), LastSeen: ms(b.Last.Value)}
		for _, h := range b.IDs.Hits.Hits {
			f.EventIDs = append(f.EventIDs, h.Source.EventID)
		}
		if group != "" {
			f.Title = fmt.Sprintf("%s: %s %s (%d event dalam %d menit)", r.Name, r.GroupBy, group, count, mins)
		} else {
			f.Title = fmt.Sprintf("%s (%d event dalam %d menit)", r.Name, count, mins)
		}
		return f
	}
	if r.GroupBy == "" {
		if out.Hits.Total.Value < r.Threshold || out.Hits.Total.Value == 0 {
			return nil, nil
		}
		return []Finding{finding("", out.Hits.Total.Value, out.Aggregations.bucketAggs)}, nil
	}
	var res []Finding
	for _, b := range out.Aggregations.G.Buckets {
		if b.DocCount >= r.Threshold {
			res = append(res, finding(fmt.Sprint(b.Key), b.DocCount, b.bucketAggs))
		}
	}
	return res, nil
}

func iocRule(ctx context.Context, search Searcher, source IOCSource, r Rule, from, to time.Time) ([]Finding, error) {
	if source == nil {
		return nil, errors.New("sumber IOC tidak tersedia")
	}
	entries, err := source(ctx)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	list := make([]iocmatch.IOC, len(entries))
	byID := map[string]IOCEntry{}
	for i, e := range entries {
		list[i] = e.IOC
		byID[e.ID] = e
	}
	res, err := iocmatch.Run(ctx, search, list, from, to, 100)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, m := range res.Matches {
		e, ok := byID[m.IOCID]
		if !ok {
			continue
		}
		f := Finding{Group: e.Value, Count: m.Hits, LastSeen: time.UnixMilli(m.LastSeen).UTC(), FirstSeen: time.UnixMilli(m.LastSeen).UTC(),
			Title: fmt.Sprintf("IOC terdeteksi: %s (%s, %d event)", e.Value, e.Type, m.Hits)}
		// Severity: yang lebih tinggi antara aturan dan IOC itu sendiri.
		f.Severity = r.Severity
		if SeverityRank(e.Severity) > SeverityRank(f.Severity) {
			f.Severity = e.Severity
		}
		for _, ev := range res.Events {
			for _, id := range ev.IOCIDs {
				if id != m.IOCID || len(f.EventIDs) >= 20 {
					continue
				}
				var src struct {
					EventID string `json:"event_id"`
				}
				if json.Unmarshal(ev.Source, &src) == nil && src.EventID != "" {
					f.EventIDs = append(f.EventIDs, src.EventID)
					if t := time.UnixMilli(int64(ev.At)).UTC(); t.Before(f.FirstSeen) {
						f.FirstSeen = t
					}
				}
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// Template: aturan siap pakai yang bisa ditambahkan dari UI.
type Template struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Kind        string   `json:"kind"`
	Severity    string   `json:"severity"`
	Filters     Filters  `json:"filters"`
	GroupBy     string   `json:"group_by"`
	Threshold   int      `json:"threshold"`
	Window      int      `json:"window_minutes"`
	Suppress    int      `json:"suppress_minutes"`
	MITRE       []string `json:"mitre"`
}

var Templates = []Template{
	{ID: "ioc-match", Name: "IOC terdeteksi di log", Description: "Log yang memuat IP, domain, hash, atau URL dari daftar IOC Threat Intel tenant ini.",
		Kind: "ioc", Severity: "high", Window: 10, Suppress: 240},
	{ID: "brute-force", Name: "Brute force login", Description: "Banyak login gagal dari satu source IP dalam waktu singkat.",
		Kind: "threshold", Severity: "high", Filters: Filters{Q: `"failed password" OR "authentication failure" OR "login failed" OR "failed login" OR "invalid user"`},
		GroupBy: "source_ip", Threshold: 10, Window: 5, Suppress: 60, MITRE: []string{"T1110"}},
	{ID: "critical-event", Name: "Event critical", Description: "Setiap event dengan severity critical, dikelompokkan per host.",
		Kind: "threshold", Severity: "critical", Filters: Filters{Severity: "critical"}, GroupBy: "hostname", Threshold: 1, Window: 5, Suppress: 60},
	{ID: "high-burst-ip", Name: "Lonjakan alert high dari satu IP", Description: "Banyak event high dari satu source IP: indikasi serangan aktif atau scanning.",
		Kind: "threshold", Severity: "medium", Filters: Filters{Severity: "high"}, GroupBy: "source_ip", Threshold: 20, Window: 15, Suppress: 120},
	{ID: "credential-access", Name: "Aktivitas Credential Access (MITRE)", Description: "Event bertaktik MITRE ATT&CK Credential Access pada satu host.",
		Kind: "threshold", Severity: "high", Filters: Filters{Tactic: "Credential Access"}, GroupBy: "hostname", Threshold: 5, Window: 10, Suppress: 120, MITRE: []string{"TA0006"}},
	{ID: "lateral-movement", Name: "Indikasi lateral movement (MITRE)", Description: "Event bertaktik MITRE ATT&CK Lateral Movement pada satu host.",
		Kind: "threshold", Severity: "high", Filters: Filters{Tactic: "Lateral Movement"}, GroupBy: "hostname", Threshold: 1, Window: 10, Suppress: 120, MITRE: []string{"TA0008"}},
}
