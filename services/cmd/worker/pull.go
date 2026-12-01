package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"corevia/services/internal/config"
	"corevia/services/internal/retention"
	"corevia/services/internal/secret"
	"corevia/services/internal/wazuhpull"
)

const (
	pullPageSize     = 500
	pullMaxPages     = 20            // live: per integrasi per putaran; sisanya putaran berikutnya
	backfillMaxPages = 40            // riwayat: setelah live, per putaran
	liveStartWindow  = 1 * time.Hour // tarikan pertama mulai dari 1 jam terakhir
)

// puller menarik alert dari Wazuh Indexer lalu menaruhnya di events.raw, jalur yang sama dengan push.
type puller struct {
	db            *pgxpool.Pool
	kafka         *kgo.Client
	box           *secret.Box
	allowInsecure bool
}

type pullSource struct {
	integrationID, tenantID, name string
	src                           wazuhpull.Source
	checkpoint                    json.RawMessage
	mapping                       string
	agentIDs                      []string
	conflicts                     []string
	retentionDays                 int
	liveFrom                      *time.Time
	backfillDays                  int
	backfillCursor                json.RawMessage
	backfillDone                  bool
}

// agentFilter: nil = semua agent (mapping "all"). Error = jangan tarik apa pun.
func (s pullSource) agentFilter() ([]string, error) {
	if len(s.conflicts) > 0 {
		return nil, fmt.Errorf("tenant mapping bentrok dengan integrasi lain pada indexer yang sama (%s); pull dihentikan", strings.Join(s.conflicts, ", "))
	}
	if s.mapping == "all" {
		return nil, nil
	}
	if len(s.agentIDs) == 0 {
		return nil, fmt.Errorf("mapping %q belum punya agent (sinkron Wazuh API belum berhasil?); pull ditunda", s.mapping)
	}
	return s.agentIDs, nil
}

func (p *puller) loop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		sources, err := p.due(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("wazuh pull: %v", err)
			}
			continue
		}
		for _, s := range sources {
			if ctx.Err() != nil {
				return
			}
			p.pull(ctx, s)
		}
	}
}

func (p *puller) due(ctx context.Context) ([]pullSource, error) {
	rows, err := p.db.Query(ctx, `SELECT integration_id::text, tenant_id::text, name, url, username, password_enc,
		index_pattern, coalesce(ca_pem, ''), insecure_tls, checkpoint, mapping, agent_ids, conflicts, retention_days,
		live_from, backfill_days, backfill_cursor, backfill_done FROM app_wazuh_pull_due()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pullSource
	for rows.Next() {
		var s pullSource
		var enc []byte
		var cp, bf []byte
		if err := rows.Scan(&s.integrationID, &s.tenantID, &s.name, &s.src.URL, &s.src.Username, &enc,
			&s.src.IndexPattern, &s.src.CAPEM, &s.src.Insecure, &cp, &s.mapping, &s.agentIDs, &s.conflicts, &s.retentionDays,
			&s.liveFrom, &s.backfillDays, &bf, &s.backfillDone); err != nil {
			return nil, err
		}
		s.checkpoint = cp
		s.backfillCursor = bf
		pw, err := p.box.Open(enc, s.integrationID)
		if err != nil {
			p.fail(ctx, s, err)
			continue
		}
		s.src.Password = string(pw)
		if s.src.Insecure && !p.allowInsecure {
			s.src.Insecure = false // flag DB diabaikan kecuali diizinkan environment
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *puller) fail(ctx context.Context, s pullSource, err error) {
	log.Printf("wazuh pull %s (%s): %v", s.name, s.integrationID, err)
	if _, e := p.db.Exec(ctx, "SELECT app_wazuh_pull_failure($1, $2)", s.integrationID, err.Error()); e != nil {
		log.Printf("wazuh pull: catat gagal: %v", e)
	}
}

// publish mengirim satu halaman ke events.raw (jalur normalisasi yang sama dengan push) dan menunggu ack broker.
func (p *puller) publish(ctx context.Context, s pullSource, hits []wazuhpull.Hit) error {
	received := time.Now().UTC().Format(time.RFC3339Nano)
	records := make([]*kgo.Record, len(hits))
	for i, h := range hits {
		records[i] = &kgo.Record{Topic: config.TopicRaw, Key: []byte(s.tenantID), Value: h.Raw, Headers: []kgo.RecordHeader{
			{Key: "tenant_id", Value: []byte(s.tenantID)},
			{Key: "integration_id", Value: []byte(s.integrationID)},
			{Key: "source_type", Value: []byte("wazuh")},
			{Key: "source_name", Value: []byte(s.name)},
			{Key: "received_at", Value: []byte(received)},
		}}
	}
	return p.kafka.ProduceSync(ctx, records...).FirstErr()
}

// pull: live dulu (alert terbaru untuk SOC), lalu backfill riwayat mundur bila masih ada waktu di putaran ini.
// Cursor hanya maju setelah broker meng-ack; event_id deterministik mencegah duplikat bila halaman dibaca ulang.
func (p *puller) pull(ctx context.Context, s pullSource) {
	agents, err := s.agentFilter()
	if err != nil {
		p.fail(ctx, s, err)
		return
	}
	client, err := wazuhpull.NewClient(s.src)
	if err != nil {
		p.fail(ctx, s, err)
		return
	}
	now := time.Now()
	if s.liveFrom == nil {
		start := now.Add(-liveStartWindow).UTC()
		if _, err := p.db.Exec(ctx, "SELECT app_wazuh_live_start($1, $2)", s.integrationID, start); err != nil {
			p.fail(ctx, s, err)
			return
		}
		s.liveFrom = &start
	}

	// 1. Live: maju dari checkpoint.
	cursor, live := s.checkpoint, 0
	var last *time.Time
	for page := 0; page < pullMaxPages; page++ {
		hits, err := client.Page(ctx, s.src, cursor, wazuhpull.Live(*s.liveFrom, now), pullPageSize, agents)
		if err != nil {
			p.fail(ctx, s, err)
			return
		}
		if len(hits) == 0 {
			break
		}
		if err := p.publish(ctx, s, hits); err != nil {
			p.fail(ctx, s, err) // cursor tidak maju; halaman ini dibaca ulang nanti
			return
		}
		cursor = hits[len(hits)-1].Sort
		t := hits[len(hits)-1].Time
		last = &t
		live += len(hits)
		if _, err := p.db.Exec(ctx, "SELECT app_wazuh_pull_success($1, $2, $3, $4)", s.integrationID, []byte(cursor), last, len(hits)); err != nil {
			log.Printf("wazuh pull %s: simpan checkpoint: %v", s.name, err)
			return
		}
		if len(hits) < pullPageSize {
			break
		}
	}
	if live == 0 { // tetap catat sukses supaya jadwal berikutnya mengikuti interval
		if _, err := p.db.Exec(ctx, "SELECT app_wazuh_pull_success($1, NULL, NULL, 0)", s.integrationID); err != nil {
			log.Printf("wazuh pull %s: %v", s.name, err)
		}
	}

	// 2. Backfill: mundur dari live_from sampai batas riwayat (tidak melewati retensi tenant).
	back := 0
	var position time.Time
	if !s.backfillDone && s.backfillDays > 0 {
		floor := now.AddDate(0, 0, -s.backfillDays)
		if cut := retention.Cutoff(now, s.retentionDays); cut.After(floor) {
			floor = cut
		}
		bcursor := s.backfillCursor
		for page := 0; page < backfillMaxPages; page++ {
			hits, err := client.Page(ctx, s.src, bcursor, wazuhpull.Backfill(floor, *s.liveFrom), pullPageSize, agents)
			if err != nil {
				p.fail(ctx, s, err)
				return
			}
			done := len(hits) < pullPageSize
			if len(hits) > 0 {
				if err := p.publish(ctx, s, hits); err != nil {
					p.fail(ctx, s, err)
					return
				}
				bcursor = hits[len(hits)-1].Sort
				position = hits[len(hits)-1].Time
				back += len(hits)
			}
			var pos *time.Time
			if !position.IsZero() {
				pos = &position
			}
			if _, err := p.db.Exec(ctx, "SELECT app_wazuh_backfill_progress($1, $2, $3, $4, $5)",
				s.integrationID, nullJSON(bcursor), pos, len(hits), done); err != nil {
				log.Printf("wazuh backfill %s: simpan cursor: %v", s.name, err)
				return
			}
			if done {
				log.Printf("wazuh backfill %s: selesai sampai %s", s.name, floor.Format(time.RFC3339))
				break
			}
		}
	}
	if live > 0 || back > 0 {
		msg := fmt.Sprintf("wazuh pull %s: live %d alert", s.name, live)
		if last != nil {
			msg += " sampai " + last.Format(time.RFC3339)
		}
		if back > 0 {
			msg += fmt.Sprintf(", riwayat %d alert mundur sampai %s", back, position.Format(time.RFC3339))
		}
		log.Print(msg)
	}
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return []byte(b)
}

func newPuller(db *pgxpool.Pool, kafka *kgo.Client) *puller {
	key := os.Getenv("INTEGRATION_SECRET_KEY")
	if key == "" {
		log.Print("wazuh pull nonaktif: INTEGRATION_SECRET_KEY kosong")
		return nil
	}
	box, err := secret.New(key)
	if err != nil {
		log.Fatal(err)
	}
	return &puller{db: db, kafka: kafka, box: box, allowInsecure: config.Or("WAZUH_ALLOW_INSECURE", "") == "1"}
}
