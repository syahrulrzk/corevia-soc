// worker menormalisasi event dari broker lalu menyimpannya ke OpenSearch.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"corevia/services/internal/config"
	"corevia/services/internal/event"
	"corevia/services/internal/secret"
)

const template = `{"index_patterns":["events-*"],"template":{
 "settings":{"number_of_shards":1,"number_of_replicas":0},
 "mappings":{"dynamic":"strict","properties":{
  "event_id":{"type":"keyword"},"tenant_id":{"type":"keyword"},"integration_id":{"type":"keyword"},
  "event_time":{"type":"date"},"ingestion_time":{"type":"date"},
  "source_type":{"type":"keyword"},"source_name":{"type":"keyword"},
  "event_category":{"type":"keyword","ignore_above":256},"severity":{"type":"keyword"},
  "hostname":{"type":"keyword","ignore_above":256},"source_ip":{"type":"ip"},"destination_ip":{"type":"ip"},
  "message":{"type":"text"},"mitre_id":{"type":"keyword","ignore_above":64},
  "mitre_tactic":{"type":"keyword","ignore_above":64},"raw_event":{"type":"text"}}}}}`

var tenantPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

var client = &http.Client{Timeout: 30 * time.Second}

func call(ctx context.Context, method, url, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err == nil && res.StatusCode >= 300 {
		err = fmt.Errorf("opensearch status %d", res.StatusCode)
	}
	return out, err
}

func dlq(r *kgo.Record, reason string) *kgo.Record {
	headers := append([]kgo.RecordHeader{}, r.Headers...)
	headers = append(headers, kgo.RecordHeader{Key: "error", Value: []byte(reason)})
	return &kgo.Record{Topic: config.TopicDLQ, Key: r.Key, Value: r.Value, Headers: headers}
}

func parse(r *kgo.Record) (event.Event, error) {
	h := map[string]string{}
	for _, x := range r.Headers {
		h[x.Key] = string(x.Value)
	}
	received, err := time.Parse(time.RFC3339Nano, h["received_at"])
	if err != nil || !tenantPattern.MatchString(h["tenant_id"]) {
		return event.Event{}, fmt.Errorf("header tidak valid")
	}
	return event.Normalize(event.Meta{TenantID: h["tenant_id"], IntegrationID: h["integration_id"],
		SourceType: h["source_type"], SourceName: h["source_name"], ReceivedAt: received}, r.Value)
}

// index mengirim satu batch. Mengembalikan record yang ditolak permanen.
// Error berarti seluruh batch harus dicoba lagi (aman karena op "create" + id deterministik).
func index(ctx context.Context, base string, records []*kgo.Record) ([]*kgo.Record, error) {
	var body bytes.Buffer
	var sent, rejected []*kgo.Record
	enc := json.NewEncoder(&body)
	for _, r := range records {
		e, err := parse(r)
		if err != nil {
			rejected = append(rejected, dlq(r, err.Error()))
			continue
		}
		name := "events-" + e.TenantID + "-" + e.EventTime.Format("2006.01.02")
		if err := enc.Encode(map[string]any{"create": map[string]string{"_index": name, "_id": e.EventID}}); err != nil {
			return nil, err
		}
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
		sent = append(sent, r)
	}
	if len(sent) == 0 {
		return rejected, nil
	}
	out, err := call(ctx, "POST", base+"/_bulk", "application/x-ndjson", body.Bytes())
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []map[string]struct {
			Status int `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &result); err != nil || len(result.Items) != len(sent) {
		return nil, fmt.Errorf("respons bulk tidak terbaca")
	}
	for i, item := range result.Items {
		switch status := item["create"].Status; {
		case status < 300 || status == http.StatusConflict: // 409 = sudah tersimpan
		case status == http.StatusBadRequest:
			rejected = append(rejected, dlq(sent[i], "ditolak OpenSearch"))
		default:
			return nil, fmt.Errorf("item bulk status %d", status)
		}
	}
	return rejected, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	base := config.Or("OPENSEARCH_URL", "http://127.0.0.1:19200")
	if _, err := call(ctx, "PUT", base+"/_index_template/events", "application/json", []byte(template)); err != nil {
		log.Fatalf("template: %v", err)
	}
	// Retensi dan Wazuh pull butuh PostgreSQL. Tanpa DATABASE_URL keduanya tidak jalan.
	var db *pgxpool.Pool
	if dsn := config.Or("DATABASE_URL", ""); dsn != "" {
		var err error
		if db, err = pgxpool.New(ctx, dsn); err != nil {
			log.Fatalf("database: %v", err)
		}
		defer db.Close()
		every, err := time.ParseDuration(config.Or("RETENTION_INTERVAL", "1h"))
		if err != nil || every < time.Minute {
			log.Fatalf("RETENTION_INTERVAL tidak valid (minimal 1m)")
		}
		e := &enforcer{base: base, db: db, dryRun: config.Or("RETENTION_DRY_RUN", "") == "1"}
		go e.loop(ctx, every)
		log.Printf("retensi aktif: tiap %s, dry_run=%v", every, e.dryRun)
	} else {
		log.Print("retensi dan wazuh pull nonaktif: DATABASE_URL kosong")
	}
	kafka, err := kgo.NewClient(
		kgo.SeedBrokers(config.Or("KAFKA_BROKERS", "127.0.0.1:19092")),
		kgo.ConsumerGroup("corevia-worker"), kgo.ConsumeTopics(config.TopicRaw),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll())
	if err != nil {
		log.Fatal(err)
	}
	defer kafka.Close()
	if db != nil {
		// Deteksi otomatis + notifikasi (migrasi 018). Secret channel butuh INTEGRATION_SECRET_KEY.
		d := &detector{base: base, db: db, appURL: strings.TrimSuffix(config.Or("APP_URL", ""), "/")}
		if key := os.Getenv("INTEGRATION_SECRET_KEY"); key != "" {
			if d.box, err = secret.New(key); err != nil {
				log.Fatal(err)
			}
		} else {
			log.Print("notifikasi alert nonaktif: INTEGRATION_SECRET_KEY kosong")
		}
		go d.loop(ctx)
		log.Print("deteksi otomatis aktif (tiap menit)")
		if p := newPuller(db, kafka); p != nil {
			go p.loop(ctx)
			go p.metaLoop(ctx)
			log.Print("wazuh pull, sinkron agent, dan tes koneksi aktif")
		}
	}
	log.Print("worker jalan")
	for ctx.Err() == nil {
		fetches := kafka.PollRecords(ctx, 500)
		fetches.EachError(func(t string, p int32, err error) {
			if ctx.Err() == nil {
				log.Printf("fetch %s/%d: %v", t, p, err)
			}
		})
		records := fetches.Records()
		for len(records) > 0 && ctx.Err() == nil {
			rejected, err := index(ctx, base, records)
			if err == nil && len(rejected) > 0 {
				err = kafka.ProduceSync(ctx, rejected...).FirstErr()
			}
			if err == nil {
				// Offset di-commit hanya setelah data aman tersimpan.
				err = kafka.CommitRecords(ctx, records...)
			}
			if err != nil {
				log.Printf("batch gagal, dicoba lagi: %v", err)
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
				continue
			}
			log.Printf("diproses=%d dlq=%d", len(records), len(rejected))
			records = nil
		}
		kafka.AllowRebalance()
	}
}
