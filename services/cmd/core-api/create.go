package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"corevia/services/internal/netguard"
)

var (
	slugPattern    = regexp.MustCompile(`^[a-z0-9-]{2,63}$`)
	indexPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._*-]{0,127}$`)
	groupPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	agentIDPattern = regexp.MustCompile(`^[0-9]{3,8}$`)
	retentions     = map[int]bool{7: true, 14: true, 30: true, 60: true, 90: true, 180: true, 365: true}
)

func invalid(field string) apiError { return apiError{http.StatusBadRequest, "invalid:" + field} }

func (s *server) createTenant(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Slug          string `json:"slug"`
		Name          string `json:"name"`
		RetentionDays int    `json:"retention_days"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.RetentionDays == 0 {
		in.RetentionDays = 30
	}
	switch n := utf8.RuneCountInString(in.Name); {
	case !slugPattern.MatchString(in.Slug):
		fail(w, invalid("slug"))
		return
	case n < 2 || n > 100:
		fail(w, invalid("name"))
		return
	case !retentions[in.RetentionDays]:
		fail(w, invalid("retention_days"))
		return
	}
	var id string
	err := s.tx(r.Context(), u.ID, "", "", func(tx pgx.Tx) error {
		return pgError(tx.QueryRow(r.Context(), "SELECT app_create_tenant($1, $2, $3)", in.Slug, in.Name, in.RetentionDays).Scan(&id))
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": id})
}

// checkURL: http(s)://host:port saja. Alamat internal COREVIA ditolak di sini (pesan jelas) dan
// sekali lagi oleh worker saat dial (netguard), yang juga menangkap nama host yang di-resolve ke sana.
func checkURL(raw, field string) (string, error) {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", invalid(field)
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip != nil && netguard.Blocked(ip, netguard.AllowLoopback()) {
		return "", apiError{http.StatusBadRequest, "blocked_address:" + field}
	}
	return raw, nil
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func validCA(p string) bool {
	rest := []byte(p)
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		found = true
	}
	return found && strings.TrimSpace(string(rest)) == ""
}

type wazuhInput struct {
	Name            string   `json:"name"`
	IndexerURL      string   `json:"indexer_url"`
	IndexerUsername string   `json:"indexer_username"`
	IndexerPassword string   `json:"indexer_password"` // ubah: kosong = tetap
	IndexPattern    string   `json:"index_pattern"`
	CAPEM           string   `json:"ca_pem"`
	CAMode          string   `json:"ca_mode"` // ubah: keep | set | clear
	InsecureTLS     bool     `json:"insecure_tls"`
	IntervalSeconds int      `json:"interval_seconds"`
	Mapping         string   `json:"mapping"`
	AgentGroup      string   `json:"agent_group"`
	AgentIDs        []string `json:"agent_ids"`
	APIMode         string   `json:"api_mode"` // ubah: keep | set | remove; buat: set bila diisi
	APIURL          string   `json:"api_url"`
	APIUsername     string   `json:"api_username"`
	APIPassword     string   `json:"api_password"`  // ubah: kosong = tetap
	BackfillDays    *int     `json:"backfill_days"` // riwayat yang ditarik; buat: default 7, ubah: nil = tetap
	ids             []string
}

var backfillOptions = map[int]bool{0: true, 1: true, 7: true, 30: true, 90: true}

// validate menormalisasi dan memeriksa isian. Pada ubah (create=false) password boleh kosong (= tetap).
func (in *wazuhInput) validate(create bool) error {
	in.Name = strings.TrimSpace(in.Name)
	in.IndexerUsername = strings.TrimSpace(in.IndexerUsername)
	in.APIUsername = strings.TrimSpace(in.APIUsername)
	in.AgentGroup = strings.TrimSpace(in.AgentGroup)
	in.CAPEM = strings.TrimSpace(in.CAPEM)
	if in.IndexPattern == "" {
		in.IndexPattern = "wazuh-alerts-*"
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = 60
	}
	if create && in.BackfillDays == nil {
		d := 7
		in.BackfillDays = &d
	}
	if in.BackfillDays != nil && !backfillOptions[*in.BackfillDays] {
		return invalid("backfill_days")
	}
	if create {
		in.CAMode = map[bool]string{true: "set", false: "keep"}[in.CAPEM != ""]
		in.APIMode = map[bool]string{true: "set", false: "keep"}[in.APIURL != "" || in.APIUsername != "" || in.APIPassword != ""]
	}
	ok := func(v string, max int) bool { n := utf8.RuneCountInString(v); return n >= 1 && n <= max }
	var err error
	if n := utf8.RuneCountInString(in.Name); n < 2 || n > 100 {
		return invalid("name")
	}
	if in.IndexerURL, err = checkURL(in.IndexerURL, "indexer_url"); err != nil {
		return err
	}
	switch {
	case !ok(in.IndexerUsername, 128):
		return invalid("indexer_username")
	case (create || in.IndexerPassword != "") && !ok(in.IndexerPassword, 1024):
		return invalid("indexer_password")
	case !indexPattern.MatchString(in.IndexPattern):
		return invalid("index_pattern")
	case in.CAMode != "keep" && in.CAMode != "set" && in.CAMode != "clear":
		return invalid("ca_mode")
	case in.CAMode == "set" && (len(in.CAPEM) > 64<<10 || !validCA(in.CAPEM)):
		return invalid("ca_pem")
	case in.IntervalSeconds < 15 || in.IntervalSeconds > 3600:
		return invalid("interval_seconds")
	}
	switch in.APIMode {
	case "keep", "remove":
	case "set":
		if in.APIURL, err = checkURL(in.APIURL, "api_url"); err != nil {
			return err
		}
		if !ok(in.APIUsername, 128) || ((create || in.APIPassword != "") && !ok(in.APIPassword, 1024)) {
			return invalid("api_credentials")
		}
	default:
		return invalid("api_mode")
	}
	switch in.Mapping {
	case "all":
	case "group":
		if !groupPattern.MatchString(in.AgentGroup) {
			return invalid("agent_group")
		}
		if in.APIMode == "remove" || (create && in.APIMode != "set") {
			return invalid("group_requires_api")
		}
	case "ids":
		seen := map[string]bool{}
		for _, id := range in.AgentIDs {
			id = strings.TrimSpace(id)
			if !agentIDPattern.MatchString(id) {
				return invalid("agent_ids")
			}
			if !seen[id] {
				seen[id] = true
				in.ids = append(in.ids, id)
			}
		}
		if len(in.ids) == 0 || len(in.ids) > 5000 {
			return invalid("agent_ids")
		}
	default:
		return invalid("mapping")
	}
	if in.Mapping != "group" {
		in.AgentGroup = ""
	}
	if in.ids == nil {
		in.ids = []string{}
	}
	return nil
}

// seal mengenkripsi password yang diisi; nil berarti "tetap" (atau tidak ada).
func (s *server) seal(plain, context string) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	return s.box.Seal([]byte(plain), context)
}

func (s *server) needBox(w http.ResponseWriter) bool {
	if s.box == nil {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "secret_key_missing"})
		return false
	}
	return true
}

func (s *server) createWazuh(w http.ResponseWriter, r *http.Request, u user) {
	if !s.needBox(w) {
		return
	}
	var in wazuhInput
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := in.validate(true); err != nil {
		fail(w, err)
		return
	}
	id := newUUID()
	enc, err := s.seal(in.IndexerPassword, id)
	if err != nil {
		fail(w, err)
		return
	}
	var apiEnc []byte
	var apiURL, apiUser *string
	if in.APIMode == "set" {
		if apiEnc, err = s.seal(in.APIPassword, id+":api"); err != nil {
			fail(w, err)
			return
		}
		apiURL, apiUser = &in.APIURL, &in.APIUsername
	}
	err = s.tenantTx(r.Context(), u, r.PathValue("tenant"), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT app_create_wazuh_integration($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
			id, in.Name, in.IndexerURL, in.IndexerUsername, enc, in.IndexPattern, in.CAPEM, in.InsecureTLS, in.IntervalSeconds,
			in.Mapping, in.AgentGroup, in.ids, apiURL, apiUser, apiEnc)
		if err != nil {
			return pgError(err) // fungsi juga meminta tes koneksi pertama (dijalankan worker)
		}
		_, err = tx.Exec(r.Context(), "SELECT app_set_wazuh_backfill($1, $2)", id, *in.BackfillDays)
		return pgError(err)
	})
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": id})
}
