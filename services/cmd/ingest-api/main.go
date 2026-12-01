// ingest-api menerima batch event, mengautentikasi API key, lalu publish ke broker.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/time/rate"

	"corevia/services/internal/config"
	"corevia/services/internal/event"
)

const (
	maxBody  = 1 << 20
	maxBatch = 500
	maxEvent = 64 << 10
)

type server struct {
	db       *pgxpool.Pool
	kafka    *kgo.Client
	pepper   string
	unauth   *rate.Limiter // membatasi percobaan key yang salah
	mu       sync.Mutex
	limiters map[string]*rate.Limiter // per integrasi
}

type integration struct{ id, tenantID, name, sourceType string }

func (s *server) authenticate(ctx context.Context, key string) (in integration, err error) {
	hash := event.KeyHash(s.pepper, key)
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.key_hash', $1, true)", hex.EncodeToString(hash)); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT id, tenant_id, name, source_type FROM integrations WHERE key_hash = $1 AND enabled", hash).
			Scan(&in.id, &in.tenantID, &in.name, &in.sourceType)
	})
	return in, err
}

func (s *server) limiter(id string) *rate.Limiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limiters[id] == nil {
		s.limiters[id] = rate.NewLimiter(20, 40) // request per detik
	}
	return s.limiters[id]
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}

func (s *server) ingest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(key) < 32 || len(key) > 128 {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	in, err := s.authenticate(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		if !s.unauth.Allow() {
			fail(w, http.StatusTooManyRequests, "terlalu banyak percobaan")
			return
		}
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		log.Printf("auth: %v", err)
		fail(w, http.StatusServiceUnavailable, "coba lagi")
		return
	}
	if !s.limiter(in.id).Allow() {
		fail(w, http.StatusTooManyRequests, "rate limit")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "payload terlalu besar")
		return
	}
	var events []json.RawMessage
	if json.Unmarshal(body, &events) != nil || len(events) == 0 || len(events) > maxBatch {
		fail(w, http.StatusBadRequest, "body harus array JSON berisi 1-500 event")
		return
	}
	received := time.Now().UTC().Format(time.RFC3339Nano)
	records := make([]*kgo.Record, len(events))
	for i, e := range events {
		if len(e) > maxEvent {
			fail(w, http.StatusRequestEntityTooLarge, "satu event melebihi 64 KB")
			return
		}
		records[i] = &kgo.Record{Topic: config.TopicRaw, Key: []byte(in.tenantID), Value: e, Headers: []kgo.RecordHeader{
			{Key: "tenant_id", Value: []byte(in.tenantID)},
			{Key: "integration_id", Value: []byte(in.id)},
			{Key: "source_type", Value: []byte(in.sourceType)},
			{Key: "source_name", Value: []byte(in.name)},
			{Key: "received_at", Value: []byte(received)},
		}}
	}
	// Sukses hanya setelah broker meng-ack.
	if err := s.kafka.ProduceSync(ctx, records...).FirstErr(); err != nil {
		log.Printf("produce: %v", err)
		fail(w, http.StatusServiceUnavailable, "coba lagi")
		return
	}
	reply(w, http.StatusAccepted, map[string]int{"accepted": len(records)})
}

func main() {
	ctx := context.Background()
	db, err := pgxpool.New(ctx, config.Must("DATABASE_URL"))
	if err != nil {
		log.Fatal("konfigurasi database tidak valid")
	}
	kafka, err := kgo.NewClient(kgo.SeedBrokers(config.Or("KAFKA_BROKERS", "127.0.0.1:19092")), kgo.RequiredAcks(kgo.AllISRAcks()))
	if err != nil {
		log.Fatal(err)
	}
	admin := kadm.NewClient(kafka)
	res, err := admin.CreateTopics(ctx, 3, 1, nil, config.TopicRaw, config.TopicDLQ)
	if err != nil {
		log.Fatalf("topic: %v", err)
	}
	for _, t := range res {
		if t.Err != nil && !strings.Contains(t.Err.Error(), "TOPIC_ALREADY_EXISTS") {
			log.Fatalf("topic %s: %v", t.Topic, t.Err)
		}
	}

	s := &server{db: db, kafka: kafka, pepper: config.Must("INGEST_KEY_PEPPER"),
		unauth: rate.NewLimiter(5, 10), limiters: map[string]*rate.Limiter{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", s.ingest)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	addr := config.Or("INGEST_ADDR", "127.0.0.1:18001")
	log.Printf("ingest-api di %s", addr)
	log.Fatal((&http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}).ListenAndServe())
}
