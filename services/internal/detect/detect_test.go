package detect

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"corevia/services/internal/iocmatch"
)

func TestThresholdGrouped(t *testing.T) {
	var sent map[string]any
	search := func(_ context.Context, body map[string]any) ([]byte, error) {
		sent = body
		return []byte(`{"_shards":{"failed":0},"hits":{"total":{"value":25}},"aggregations":{"g":{"buckets":[
			{"key":"203.0.113.7","doc_count":15,"first":{"value":1764560000000},"last":{"value":1764560100000},
			 "ids":{"hits":{"hits":[{"_source":{"event_id":"e1"}},{"_source":{"event_id":"e2"}}]}}},
			{"key":"198.51.100.2","doc_count":3,"first":{"value":1},"last":{"value":2},"ids":{"hits":{"hits":[]}}}]}}}`), nil
	}
	r := Rule{Name: "Brute force", Kind: "threshold", Severity: "high", Filters: Filters{Q: `"failed password"`, Host: "web-1"},
		GroupBy: "source_ip", Threshold: 10, Window: 5 * time.Minute}
	got, err := Evaluate(context.Background(), search, nil, r, time.Now())
	if err != nil || len(got) != 1 || got[0].Group != "203.0.113.7" || got[0].Count != 15 || len(got[0].EventIDs) != 2 || got[0].Severity != "high" {
		t.Fatalf("findings = %+v, %v", got, err)
	}
	raw, _ := json.Marshal(sent)
	for _, want := range []string{`"min_doc_count":10`, `"field":"source_ip"`, `"hostname":"web-1"`, `simple_query_string`, `"event_time"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("query tidak memuat %s: %s", want, raw)
		}
	}
	// Shard gagal = error, bukan "tidak ada kejadian".
	_, err = Evaluate(context.Background(), func(context.Context, map[string]any) ([]byte, error) {
		return []byte(`{"_shards":{"failed":2},"hits":{"total":{"value":0}}}`), nil
	}, nil, r, time.Now())
	if err == nil {
		t.Error("shard gagal tidak dilaporkan")
	}
}

func TestThresholdUngrouped(t *testing.T) {
	search := func(context.Context, map[string]any) ([]byte, error) {
		return []byte(`{"_shards":{"failed":0},"hits":{"total":{"value":2}},"aggregations":{"first":{"value":1},"last":{"value":2},"ids":{"hits":{"hits":[{"_source":{"event_id":"x"}}]}}}}`), nil
	}
	r := Rule{Name: "Critical", Kind: "threshold", Severity: "critical", Filters: Filters{Severity: "critical"}, Threshold: 3, Window: time.Minute}
	if got, _ := Evaluate(context.Background(), search, nil, r, time.Now()); len(got) != 0 {
		t.Errorf("di bawah ambang memicu alert: %+v", got)
	}
	r.Threshold = 1
	if got, _ := Evaluate(context.Background(), search, nil, r, time.Now()); len(got) != 1 || got[0].Count != 2 || got[0].EventIDs[0] != "x" {
		t.Errorf("tanpa grup: %+v", got)
	}
}

func TestIOCRule(t *testing.T) {
	search := func(_ context.Context, body map[string]any) ([]byte, error) {
		return []byte(`{"_shards":{"failed":0},"hits":{"total":{"value":1},"hits":[{"_source":{"event_id":"ev1"},"matched_queries":["i1"],"sort":[1764560000000]}]},
			"aggregations":{"m":{"buckets":{"i1":{"doc_count":1,"last":{"value":1764560000000}},"i2":{"doc_count":0,"last":{"value":null}}}}}}`), nil
	}
	source := func(context.Context) ([]IOCEntry, error) {
		return []IOCEntry{{IOC: iocmatch.IOC{ID: "i1", Type: "ip", Value: "203.0.113.7"}, Severity: "critical"},
			{IOC: iocmatch.IOC{ID: "i2", Type: "domain", Value: "evil.example"}, Severity: "low"}}, nil
	}
	got, err := Evaluate(context.Background(), search, source, Rule{Name: "IOC", Kind: "ioc", Severity: "high", Window: 10 * time.Minute}, time.Now())
	if err != nil || len(got) != 1 || got[0].Group != "203.0.113.7" || got[0].Severity != "critical" || len(got[0].EventIDs) != 1 {
		t.Fatalf("IOC findings = %+v, %v", got, err)
	}
}

func TestTemplatesValid(t *testing.T) {
	seen := map[string]bool{}
	for _, tp := range Templates {
		f := tp.Filters
		if seen[tp.ID] || SeverityRank(tp.Severity) < 0 || !GroupBy[tp.GroupBy] || f.Validate() != nil || tp.Window < 1 || tp.Suppress < 5 {
			t.Errorf("template tidak valid: %+v", tp)
		}
		seen[tp.ID] = true
	}
}
