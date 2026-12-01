package retention

import (
	"reflect"
	"testing"
	"time"
)

const (
	ta = "11111111-1111-1111-1111-111111111111"
	tb = "22222222-2222-2222-2222-222222222222"
	tc = "33333333-3333-3333-3333-333333333333"
)

func TestCutoff(t *testing.T) {
	// 31 Jan 23:30 di Jakarta masih 31 Jan 16:30 UTC.
	now := time.Date(2026, 1, 31, 23, 30, 0, 0, time.FixedZone("WIB", 7*3600))
	if got, want := Cutoff(now, 30), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("cutoff = %v, mau %v", got, want)
	}
}

func TestParse(t *testing.T) {
	cases := map[string]bool{
		"events-" + ta + "-2026.01.05":   true,
		"events-" + ta + "-2026.13.05":   false, // bulan tidak valid
		"events-" + ta + "-2026.01.05x":  false,
		"events-" + ta:                   false,
		"events-demo-a-2026.01.05":       false,
		".opendistro-job-scheduler-lock": false,
		"xevents-" + ta + "-2026.01.05":  false,
	}
	for name, want := range cases {
		if _, _, ok := Parse(name); ok != want {
			t.Errorf("Parse(%q) ok=%v, mau %v", name, ok, want)
		}
	}
}

func TestExpired(t *testing.T) {
	now := time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC)
	indices := []string{
		"events-" + ta + "-2026.01.01", // A 30 hari: < 1 Jan? tidak (sama dengan cutoff) -> simpan
		"events-" + ta + "-2025.12.31", // A: hapus
		"events-" + ta + "-2025.12.30", // A: hapus
		"events-" + tb + "-2026.01.20", // B 7 hari: cutoff 24 Jan -> hapus
		"events-" + tb + "-2026.01.24", // B: simpan
		"events-" + tc + "-2020.01.01", // C tidak dikenal -> tidak disentuh
		"events-" + ta + "-2099.01.01", // masa depan -> simpan
		"lain",
	}
	got := Expired(indices, map[string]int{ta: 30, tb: 7}, now)
	want := map[string][]string{
		ta: {"events-" + ta + "-2025.12.30", "events-" + ta + "-2025.12.31"},
		tb: {"events-" + tb + "-2026.01.20"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Expired = %v\nmau %v", got, want)
	}
}

func TestExpiredIgnoresInvalidPolicy(t *testing.T) {
	now := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	got := Expired([]string{"events-" + ta + "-2000.01.01"}, map[string]int{ta: 0}, now)
	if len(got) != 0 {
		t.Fatalf("retensi 0 tidak boleh menghapus apa pun: %v", got)
	}
}

func TestPurge(t *testing.T) {
	got := Purge([]string{"events-" + ta + "-2026.01.01", "events-" + ta + "-2099.01.01", "events-" + tb + "-2026.01.01", "lain"},
		map[string]bool{ta: true})
	if len(got) != 1 || len(got[ta]) != 2 {
		t.Fatalf("Purge = %v", got)
	}
}
