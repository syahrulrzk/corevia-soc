// Package event berisi schema event COREVIA (PRD 5.5) dan normalisasinya.
package event

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Meta berasal dari server (hasil autentikasi API key), tidak pernah dari payload.
type Meta struct {
	TenantID      string
	IntegrationID string
	SourceType    string
	SourceName    string
	ReceivedAt    time.Time
}

type Event struct {
	EventID       string    `json:"event_id"`
	TenantID      string    `json:"tenant_id"`
	IntegrationID string    `json:"integration_id"`
	EventTime     time.Time `json:"event_time"`
	IngestionTime time.Time `json:"ingestion_time"`
	SourceType    string    `json:"source_type"`
	SourceName    string    `json:"source_name"`
	Category      string    `json:"event_category,omitempty"`
	Severity      string    `json:"severity"`
	Hostname      string    `json:"hostname,omitempty"`
	SourceIP      string    `json:"source_ip,omitempty"`
	DestinationIP string    `json:"destination_ip,omitempty"`
	Message       string    `json:"message,omitempty"`
	MitreID       []string  `json:"mitre_id,omitempty"`
	MitreTactic   []string  `json:"mitre_tactic,omitempty"`
	RawEvent      string    `json:"raw_event"`
}

// KeyHash adalah HMAC-SHA-256 API key dengan pepper server.
func KeyHash(pepper, key string) []byte {
	m := hmac.New(sha256.New, []byte(pepper))
	m.Write([]byte(key))
	return m.Sum(nil)
}

func Normalize(meta Meta, raw []byte) (Event, error) {
	var doc map[string]any
	if !utf8.Valid(raw) {
		return Event{}, errors.New("payload bukan UTF-8")
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return Event{}, errors.New("payload bukan objek JSON")
	}
	e := Event{
		TenantID: meta.TenantID, IntegrationID: meta.IntegrationID,
		SourceType: meta.SourceType, SourceName: meta.SourceName,
		IngestionTime: meta.ReceivedAt.UTC(), RawEvent: string(raw), Severity: "low",
	}
	var originalID, timeText string
	switch meta.SourceType {
	case "wazuh":
		originalID = str(doc, "id")
		timeText = str(doc, "timestamp")
		level, err := strconv.Atoi(str(doc, "rule", "level"))
		if err != nil {
			return Event{}, errors.New("alert Wazuh tanpa rule.level")
		}
		e.Severity = wazuhSeverity(level)
		e.Message = str(doc, "rule", "description")
		e.Hostname = str(doc, "agent", "name")
		e.SourceIP = str(doc, "data", "srcip")
		e.DestinationIP = str(doc, "data", "dstip")
		e.MitreID = list(doc, "rule", "mitre", "id")
		e.MitreTactic = list(doc, "rule", "mitre", "tactic")
		e.Category = wazuhCategory(list(doc, "rule", "groups"))
	case "generic":
		originalID = str(doc, "id")
		timeText = str(doc, "event_time")
		switch s := strings.ToLower(str(doc, "severity")); s {
		case "critical", "high", "medium", "low":
			e.Severity = s
		case "":
		default:
			return Event{}, errors.New("severity tidak dikenal")
		}
		e.Category = str(doc, "event_category")
		e.Message = str(doc, "message")
		e.Hostname = str(doc, "hostname")
		e.SourceIP = str(doc, "source_ip")
		e.DestinationIP = str(doc, "destination_ip")
	default:
		return Event{}, errors.New("source_type tidak dikenal")
	}

	e.EventTime = e.IngestionTime
	if timeText != "" {
		t, err := parseTime(timeText)
		if err != nil {
			return Event{}, errors.New("timestamp tidak valid")
		}
		e.EventTime = t.UTC()
	}
	if e.EventTime.Year() < 2000 || e.EventTime.After(e.IngestionTime.Add(24*time.Hour)) {
		return Event{}, errors.New("timestamp di luar rentang wajar")
	}
	e.SourceIP, e.DestinationIP = ip(e.SourceIP), ip(e.DestinationIP)

	// Deterministik: retry tidak membuat duplikat.
	seed := originalID
	if seed == "" {
		seed = e.RawEvent
	}
	sum := sha256.Sum256([]byte(meta.TenantID + "\x00" + meta.IntegrationID + "\x00" + seed))
	e.EventID = hex.EncodeToString(sum[:])
	return e, nil
}

// Kategori dari rule.groups Wazuh. Grup modul (FIM, SCA, vulnerability, ...) lebih bermakna
// daripada grup pertama yang biasanya hanya sumber log (mis. "syslog").
var wazuhGroupCategory = []struct{ group, category string }{
	{"syscheck", "file_integrity"},
	{"syscheck_file", "file_integrity"},
	{"vulnerability-detector", "vulnerability"},
	{"sca", "configuration_assessment"},
	{"rootcheck", "rootcheck"},
	{"authentication_failed", "authentication"},
	{"authentication_failures", "authentication"},
	{"authentication_success", "authentication"},
	{"invalid_login", "authentication"},
	{"web", "web"},
	{"ids", "intrusion_detection"},
}

func wazuhCategory(groups []string) string {
	set := map[string]bool{}
	for _, g := range groups {
		set[g] = true
	}
	for _, m := range wazuhGroupCategory {
		if set[m.group] {
			return m.category
		}
	}
	if len(groups) > 0 {
		return groups[0]
	}
	return ""
}

func wazuhSeverity(level int) string {
	switch {
	case level >= 15:
		return "critical"
	case level >= 12:
		return "high"
	case level >= 7:
		return "medium"
	}
	return "low"
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05.999999999-0700", s) // format Wazuh
}

func ip(s string) string {
	if net.ParseIP(s) == nil {
		return ""
	}
	return s
}

func get(doc map[string]any, path ...string) any {
	var cur any = doc
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func str(doc map[string]any, path ...string) string {
	switch v := get(doc, path...).(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func list(doc map[string]any, path ...string) []string {
	items, _ := get(doc, path...).([]any)
	var out []string
	for _, i := range items {
		if s, ok := i.(string); ok && len(out) < 20 {
			out = append(out, s)
		}
	}
	return out
}
