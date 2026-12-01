// Package retention memilih index event yang sudah melewati batas retensi tenant.
package retention

import (
	"regexp"
	"sort"
	"time"
)

// Index harian: events-<tenant_uuid>-YYYY.MM.dd (lihat cmd/worker).
var indexName = regexp.MustCompile(`^events-([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})-(\d{4}\.\d{2}\.\d{2})$`)

// Cutoff: index bertanggal sebelum hari ini dikurangi days (UTC) sudah kedaluwarsa.
// Dengan days=30 pada 31 Jan, index 1 Jan dihapus dan 2 Jan masih disimpan.
func Cutoff(now time.Time, days int) time.Time {
	y, m, d := now.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -days)
}

// Parse mengembalikan tenant dan tanggal dari nama index. ok=false untuk nama lain.
func Parse(name string) (tenant string, day time.Time, ok bool) {
	m := indexName.FindStringSubmatch(name)
	if m == nil {
		return "", time.Time{}, false
	}
	day, err := time.Parse("2006.01.02", m[2])
	if err != nil {
		return "", time.Time{}, false
	}
	return m[1], day, true
}

// Expired mengelompokkan index kedaluwarsa per tenant.
// Index milik tenant yang tidak ada di policy tidak pernah disentuh.
func Expired(indices []string, policy map[string]int, now time.Time) map[string][]string {
	out := map[string][]string{}
	for _, name := range indices {
		tenant, day, ok := Parse(name)
		if !ok {
			continue
		}
		days, known := policy[tenant]
		if !known || days < 1 {
			continue
		}
		if day.Before(Cutoff(now, days)) {
			out[tenant] = append(out[tenant], name)
		}
	}
	for _, list := range out {
		sort.Strings(list)
	}
	return out
}

// Purge: semua index milik tenant yang sudah dihapus, apa pun tanggalnya.
func Purge(indices []string, deleted map[string]bool) map[string][]string {
	out := map[string][]string{}
	for _, name := range indices {
		if tenant, _, ok := Parse(name); ok && deleted[tenant] {
			out[tenant] = append(out[tenant], name)
		}
	}
	for _, list := range out {
		sort.Strings(list)
	}
	return out
}
