// core-api: satu-satunya jalan web ke data (doc/architecture.md §1.3).
// Identitas diambil dari access token Keycloak yang diverifikasi di sini, bukan dari klaim web.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"corevia/services/internal/config"
	"corevia/services/internal/kcadmin"
	"corevia/services/internal/oidc"
	"corevia/services/internal/secret"
)

type server struct {
	db       *pgxpool.Pool
	verifier *oidc.Verifier
	search   string      // OpenSearch base URL
	box      *secret.Box // enkripsi kredensial integrasi; nil = membuat integrasi dinonaktifkan
	kc       accounts    // akun login Keycloak; nil = undang user baru dinonaktifkan
}

type user struct {
	ID              string `json:"id"`
	Username        string `json:"username"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
}

type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string { return e.code }

var (
	errNotFound = apiError{http.StatusNotFound, "not_found"} // juga untuk tenant tanpa akses: tidak membocorkan keberadaan
	errInvalid  = apiError{http.StatusBadRequest, "invalid"}
)

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, err error) {
	var e apiError
	if errors.As(err, &e) {
		reply(w, e.status, map[string]string{"error": e.code})
		return
	}
	log.Printf("internal: %v", err)
	reply(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
}

// tx menjalankan fn dalam satu transaksi dengan konteks RLS (sama dengan withContext di web lama).
func (s *server) tx(ctx context.Context, userID, tenantID, subject string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.user_id', $1, true), set_config('app.tenant_id', $2, true), set_config('app.subject', $3, true)",
			userID, tenantID, subject); err != nil {
			return err
		}
		return fn(tx)
	})
}

type authed func(w http.ResponseWriter, r *http.Request, u user)

// auth: token wajib sah dan subject wajib terdaftar sebagai user COREVIA.
func (s *server) auth(next authed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if len(h) <= len(prefix) || h[:len(prefix)] != prefix {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		claims, err := s.verifier.Verify(r.Context(), h[len(prefix):])
		if errors.Is(err, oidc.ErrInvalid) {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if err != nil {
			log.Printf("verifikasi token: %v", err)
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		var u user
		err = s.tx(r.Context(), "", "", claims.Subject, func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), "SELECT id, username, is_platform_admin FROM users WHERE oidc_subject = $1", claims.Subject).
				Scan(&u.ID, &u.Username, &u.IsPlatformAdmin)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			reply(w, http.StatusForbidden, map[string]string{"error": "not_registered"})
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		next(w, r, u)
	}
}

// tenantTx: tenant di URL harus bisa dilihat user ini menurut RLS; selain itu 404.
func (s *server) tenantTx(ctx context.Context, u user, tenantID string, fn func(pgx.Tx) error) error {
	if !uuidPattern.MatchString(tenantID) {
		return errNotFound
	}
	return s.tx(ctx, u.ID, tenantID, "", func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT app_tenant_id() IS NOT DISTINCT FROM $1::uuid", tenantID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errNotFound
		}
		return fn(tx)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// logged mencatat metode, path, status, dan durasi. Header (termasuk token) tidak pernah dicatat.
func logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if r.URL.Path != "/healthz" {
			log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /v1/me", s.auth(s.me))
	mux.HandleFunc("GET /v1/tenants/{tenant}/sources", s.auth(s.sources))
	mux.HandleFunc("POST /v1/tenants/{tenant}/events/search", s.auth(s.searchEvents))
	mux.HandleFunc("GET /v1/tenants/{tenant}/events/{event}", s.auth(s.getEvent))
	mux.HandleFunc("GET /v1/tenants/{tenant}/incidents", s.auth(s.listIncidents))
	mux.HandleFunc("POST /v1/tenants/{tenant}/incidents", s.auth(s.createIncident))
	mux.HandleFunc("GET /v1/tenants/{tenant}/incidents/{id}", s.auth(s.getIncident))
	mux.HandleFunc("PATCH /v1/tenants/{tenant}/incidents/{id}", s.auth(s.updateIncident))
	mux.HandleFunc("POST /v1/tenants/{tenant}/incidents/{id}/notes", s.auth(s.addNote))
	mux.HandleFunc("GET /v1/tenants/{tenant}/integrations", s.auth(s.listIntegrations))
	mux.HandleFunc("POST /v1/tenants/{tenant}/integrations/{id}/test", s.auth(s.testIntegration))
	mux.HandleFunc("GET /v1/tenants/{tenant}/wazuh/agents", s.auth(s.listAgents))
	mux.HandleFunc("POST /v1/tenants", s.auth(s.createTenant))
	mux.HandleFunc("POST /v1/tenants/{tenant}/integrations/wazuh", s.auth(s.createWazuh))
	mux.HandleFunc("PATCH /v1/tenants/{tenant}", s.auth(s.updateTenant))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}", s.auth(s.deleteTenant))
	mux.HandleFunc("GET /v1/tenants/{tenant}/integrations/{id}", s.auth(s.getWazuh))
	mux.HandleFunc("PUT /v1/tenants/{tenant}/integrations/{id}/wazuh", s.auth(s.updateWazuh))
	mux.HandleFunc("POST /v1/tenants/{tenant}/integrations/{id}/enabled", s.auth(s.setIntegrationEnabled))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}/integrations/{id}", s.auth(s.deleteIntegration))
	mux.HandleFunc("GET /v1/tenants/{tenant}/iocs", s.auth(s.listIOCs))
	mux.HandleFunc("POST /v1/tenants/{tenant}/iocs", s.auth(s.addIOCs))
	mux.HandleFunc("GET /v1/tenants/{tenant}/iocs/matches", s.auth(s.matchIOCs))
	mux.HandleFunc("POST /v1/tenants/{tenant}/iocs/{id}/enabled", s.auth(s.setIOCEnabled))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}/iocs/{id}", s.auth(s.deleteIOC))
	mux.HandleFunc("GET /v1/tenants/{tenant}/detections", s.auth(s.listDetections))
	mux.HandleFunc("POST /v1/tenants/{tenant}/detections", s.auth(s.saveRule))
	mux.HandleFunc("POST /v1/tenants/{tenant}/detections/test", s.auth(s.testRule))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}/detections/{id}", s.auth(s.deleteRule))
	mux.HandleFunc("GET /v1/tenants/{tenant}/alerts", s.auth(s.listAlerts))
	mux.HandleFunc("POST /v1/tenants/{tenant}/alerts/{id}/status", s.auth(s.setAlertStatus))
	mux.HandleFunc("POST /v1/tenants/{tenant}/alerts/{id}/incident", s.auth(s.alertIncident))
	mux.HandleFunc("POST /v1/tenants/{tenant}/channels", s.auth(s.saveChannel))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}/channels/{id}", s.auth(s.deleteChannel))
	mux.HandleFunc("POST /v1/tenants/{tenant}/channels/{id}/test", s.auth(s.testChannel))
	mux.HandleFunc("GET /v1/tenants/{tenant}/ai", s.auth(s.aiOverview))
	mux.HandleFunc("PUT /v1/tenants/{tenant}/ai/settings", s.auth(s.aiSaveSettings))
	mux.HandleFunc("POST /v1/tenants/{tenant}/ai/models", s.auth(s.aiDetectModels))
	mux.HandleFunc("POST /v1/tenants/{tenant}/ai/ask", s.auth(s.aiAsk))
	mux.HandleFunc("GET /v1/tenants/{tenant}/ai/conversations/{id}", s.auth(s.aiConversation))
	mux.HandleFunc("GET /v1/tenants/{tenant}/members", s.auth(s.listMembers))
	mux.HandleFunc("POST /v1/tenants/{tenant}/members", s.auth(s.addMember))
	mux.HandleFunc("PATCH /v1/tenants/{tenant}/members/{user}", s.auth(s.setMemberRole))
	mux.HandleFunc("DELETE /v1/tenants/{tenant}/members/{user}", s.auth(s.removeMember))
	return mux
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	db, err := pgxpool.New(ctx, config.Must("DATABASE_URL"))
	if err != nil {
		log.Fatal("konfigurasi database tidak valid")
	}
	defer db.Close()
	s := &server{
		db:       db,
		verifier: oidc.NewVerifier(config.Must("OIDC_ISSUER"), config.Must("OIDC_CLIENT_ID"), config.Must("OIDC_JWKS_URL")),
		search:   config.Or("OPENSEARCH_URL", "http://127.0.0.1:19200"),
	}
	// Kunci yang sama dengan worker. Web tidak pernah memegangnya.
	if key := config.Or("INTEGRATION_SECRET_KEY", ""); key != "" {
		if s.box, err = secret.New(key); err != nil {
			log.Fatal(err)
		}
	} else {
		log.Print("INTEGRATION_SECRET_KEY kosong: membuat integrasi dinonaktifkan")
	}

	// Service account Keycloak khusus (manage-users di realm COREVIA saja). Tanpa ini, hanya user terdaftar yang bisa ditambahkan.
	if secret := config.Or("KC_ADMIN_CLIENT_SECRET", ""); secret != "" {
		s.kc = kcadmin.New(config.Must("KC_ADMIN_URL"), config.Or("KC_REALM", "corevia"), config.Or("KC_ADMIN_CLIENT_ID", "corevia-admin"), secret)
	} else {
		log.Print("KC_ADMIN_CLIENT_SECRET kosong: undang user baru dinonaktifkan")
	}

	mux := s.routes()

	addr := config.Or("CORE_ADDR", "127.0.0.1:18000")
	srv := &http.Server{Addr: addr, Handler: logged(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("core-api di %s", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
