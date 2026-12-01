package event

import (
	"testing"
	"time"
)

var meta = Meta{TenantID: "t1", IntegrationID: "i1", SourceType: "wazuh", ReceivedAt: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)}

const alert = `{"id":"1.2","timestamp":"2026-11-30T16:59:00.123+0700","tenant_id":"EVIL","rule":{"level":15,"description":"x","mitre":{"id":["T1110"],"tactic":["Credential Access"]}},"agent":{"name":"web-01"},"data":{"srcip":"203.0.113.5"}}`

func TestWazuh(t *testing.T) {
	e, err := Normalize(meta, []byte(alert))
	if err != nil {
		t.Fatal(err)
	}
	if e.TenantID != "t1" {
		t.Fatal("tenant_id dari payload tidak boleh dipakai")
	}
	if e.Severity != "critical" || e.Hostname != "web-01" || e.SourceIP != "203.0.113.5" || e.EventTime.Hour() != 9 {
		t.Fatalf("normalisasi salah: %+v", e)
	}
}

func TestEventID(t *testing.T) {
	a, _ := Normalize(meta, []byte(alert))
	b, _ := Normalize(meta, []byte(alert))
	other := meta
	other.TenantID = "t2"
	c, _ := Normalize(other, []byte(alert))
	if a.EventID != b.EventID || a.EventID == c.EventID {
		t.Fatal("event_id harus stabil per tenant dan beda antar tenant")
	}
}

func TestReject(t *testing.T) {
	generic := meta
	generic.SourceType = "generic"
	for _, raw := range []string{`[]`, `null`, `{`, `{"severity":"parah"}`, `{"event_time":"kemarin"}`, `{"event_time":"2099-01-01T00:00:00Z"}`} {
		if _, err := Normalize(generic, []byte(raw)); err == nil {
			t.Errorf("harusnya ditolak: %s", raw)
		}
	}
	e, err := Normalize(generic, []byte(`{"source_ip":"bukan-ip"}`))
	if err != nil || e.SourceIP != "" {
		t.Error("IP tidak valid harus dikosongkan")
	}
}

func TestWazuhCategory(t *testing.T) {
	cases := map[string][]string{
		"file_integrity":           {"ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"},
		"vulnerability":            {"vulnerability-detector"},
		"configuration_assessment": {"sca"},
		"authentication":           {"syslog", "sshd", "authentication_failed"},
		"syslog":                   {"syslog", "sshd"},
		"":                         nil,
	}
	for want, groups := range cases {
		if got := wazuhCategory(groups); got != want {
			t.Errorf("%v -> %q, mau %q", groups, got, want)
		}
	}
}
