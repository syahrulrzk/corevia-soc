package main

// Tes integrasi: database dev asli + JWKS palsu. Dijalankan oleh deploy/dev/test-core-api.sh.
// Dilewati jika CORE_TEST_APP_DB / CORE_TEST_OWNER_DB tidak diisi.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"corevia/services/internal/oidc"
	"corevia/services/internal/secret"
)

const issuer = "https://kc.test/realms/corevia"

var b64 = base64.RawURLEncoding

type harness struct {
	t      *testing.T
	key    *rsa.PrivateKey
	api    *httptest.Server
	owner  *pgx.Conn
	box    *secret.Box
	srv    *server
	ta, tb string
}

func setupAPI(t *testing.T) *harness {
	appDB, ownerDB := os.Getenv("CORE_TEST_APP_DB"), os.Getenv("CORE_TEST_OWNER_DB")
	if appDB == "" || ownerDB == "" {
		t.Skip("CORE_TEST_APP_DB / CORE_TEST_OWNER_DB kosong")
	}
	ctx := context.Background()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": "t", "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": b64.EncodeToString(key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	t.Cleanup(jwks.Close)
	pool, err := pgxpool.New(ctx, appDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	owner, err := pgx.Connect(ctx, ownerDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(ctx) })

	cleanup := func() {
		_, _ = owner.Exec(ctx, `DELETE FROM audit_log WHERE actor_user_id IN (SELECT id FROM users WHERE username LIKE 'zz-api-%')
			  OR tenant_id IN (SELECT id FROM tenants WHERE slug LIKE 'zz-api-%');
			DELETE FROM tenants WHERE slug LIKE 'zz-api-%'; DELETE FROM users WHERE username LIKE 'zz-api-%'`)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := owner.Exec(ctx, `
		INSERT INTO tenants (slug, name) VALUES ('zz-api-a','API A'), ('zz-api-b','API B');
		INSERT INTO users (oidc_subject, username, is_platform_admin) VALUES ('zz-api-sub-a','zz-api-a',false), ('zz-api-sub-admin','zz-api-admin',true),
		  ('zz-api-sub-v','zz-api-v',false), ('zz-api-sub-b','zz-api-b',false);
		INSERT INTO memberships SELECT t.id, u.id, 'soc_analyst' FROM tenants t, users u WHERE t.slug='zz-api-a' AND u.username='zz-api-a';
		INSERT INTO memberships SELECT t.id, u.id, 'viewer' FROM tenants t, users u WHERE t.slug='zz-api-a' AND u.username='zz-api-v';
		INSERT INTO memberships SELECT t.id, u.id, 'soc_analyst' FROM tenants t, users u WHERE t.slug='zz-api-b' AND u.username='zz-api-b';
		INSERT INTO integrations (tenant_id, name, source_type) SELECT id, 'src-'||slug, 'generic' FROM tenants WHERE slug LIKE 'zz-api-%';`); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, key: key, owner: owner}
	_ = owner.QueryRow(ctx, "SELECT id FROM tenants WHERE slug='zz-api-a'").Scan(&h.ta)
	_ = owner.QueryRow(ctx, "SELECT id FROM tenants WHERE slug='zz-api-b'").Scan(&h.tb)

	box, _ := secret.New(strings.Repeat("ab", 32))
	s := &server{db: pool, verifier: oidc.NewVerifier(issuer, "corevia-web", jwks.URL), search: searchURL(), box: box}
	h.box = box
	h.srv = s
	h.api = httptest.NewServer(s.routes())
	t.Cleanup(h.api.Close)
	return h
}

func searchURL() string {
	if v := os.Getenv("OPENSEARCH_URL"); v != "" {
		return v
	}
	return "http://127.0.0.1:19200"
}

func (h *harness) token(sub string) string {
	hd, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "t"})
	cl, _ := json.Marshal(map[string]any{"iss": issuer, "azp": "corevia-web", "typ": "Bearer", "sub": sub, "exp": time.Now().Add(time.Minute).Unix()})
	in := b64.EncodeToString(hd) + "." + b64.EncodeToString(cl)
	d := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, h.key, crypto.SHA256, d[:])
	return in + "." + b64.EncodeToString(sig)
}

func (h *harness) do(method, path, sub string, body any) (int, map[string]any) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, h.api.URL+path, rd)
	if sub != "" {
		req.Header.Set("Authorization", "Bearer "+h.token(sub))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func tenantSlugs(body map[string]any) map[string]bool {
	out := map[string]bool{}
	list, _ := body["tenants"].([]any)
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			if s, _ := m["slug"].(string); len(s) > 7 && s[:7] == "zz-api-" {
				out[s] = true
			}
		}
	}
	return out
}

func TestAPIIsolation(t *testing.T) {
	h := setupAPI(t)
	search := map[string]any{"range": "24h", "page": 1}

	if code, _ := h.do("GET", "/v1/me", "", nil); code != 401 {
		t.Errorf("tanpa token: %d, mau 401", code)
	}
	if code, b := h.do("GET", "/v1/me", "zz-api-sub-unknown", nil); code != 403 || b["error"] != "not_registered" {
		t.Errorf("subject tak terdaftar: %d %v", code, b)
	}
	if code, b := h.do("GET", "/v1/me", "zz-api-sub-a", nil); code != 200 || len(tenantSlugs(b)) != 1 || !tenantSlugs(b)["zz-api-a"] {
		t.Errorf("analyst A /v1/me: %d %v", code, tenantSlugs(b))
	}
	if code, b := h.do("GET", "/v1/me", "zz-api-sub-admin", nil); code != 200 || len(tenantSlugs(b)) != 2 {
		t.Errorf("admin /v1/me: %d %v", code, tenantSlugs(b))
	}
	if code, b := h.do("GET", "/v1/tenants/"+h.ta+"/sources", "zz-api-sub-a", nil); code != 200 || len(b["sources"].([]any)) != 1 {
		t.Errorf("analyst A sources A: %d %v", code, b)
	}
	for _, path := range []string{"/v1/tenants/" + h.tb + "/sources", "/v1/tenants/not-a-uuid/sources"} {
		if code, _ := h.do("GET", path, "zz-api-sub-a", nil); code != 404 {
			t.Errorf("analyst A %s: %d, mau 404", path, code)
		}
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/events/search", "zz-api-sub-a", search); code != 404 {
		t.Errorf("analyst A cari di B: %d, mau 404", code)
	}
	if code, b := h.do("POST", "/v1/tenants/"+h.ta+"/events/search", "zz-api-sub-a", search); code != 200 || b["total"] == nil {
		t.Errorf("analyst A cari di A: %d %v", code, b)
	}
	var audits int
	_ = h.owner.QueryRow(context.Background(), "SELECT count(*) FROM audit_log a JOIN users u ON u.id = a.actor_user_id WHERE u.username='zz-api-a' AND a.action='log.search'").Scan(&audits)
	if audits != 1 {
		t.Errorf("audit log.search = %d, mau 1 (pencarian yang ditolak tidak boleh tercatat atas tenant lain)", audits)
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/events/search", "zz-api-sub-admin", search); code != 200 {
		t.Errorf("admin cari di B: %d", code)
	}
}

func TestAPIValidation(t *testing.T) {
	h := setupAPI(t)
	path := "/v1/tenants/" + h.ta + "/events/search"
	cases := map[string]struct {
		body any
		code string
	}{
		"range tak dikenal": {map[string]any{"range": "99y", "page": 1}, "invalid"},
		"page 0":            {map[string]any{"range": "24h", "page": 0}, "invalid"},
		"page terlalu jauh": {map[string]any{"range": "24h", "page": 201}, "invalid"},
		"severity aneh":     {map[string]any{"range": "24h", "page": 1, "severity": "panic"}, "invalid"},
		"field tak dikenal": {map[string]any{"range": "24h", "page": 1, "tenant_id": "x"}, "invalid"},
		"teks > 200":        {map[string]any{"range": "24h", "page": 1, "q": string(bytes.Repeat([]byte("a"), 201))}, "invalid"},
		"ip tidak valid":    {map[string]any{"range": "24h", "page": 1, "ip": "1.2.3"}, "invalid_ip"},
	}
	for name, c := range cases {
		if code, b := h.do("POST", path, "zz-api-sub-a", c.body); code != 400 || b["error"] != c.code {
			t.Errorf("%s: %d %v", name, code, b)
		}
	}
}

func (h *harness) userID(name string) string {
	var id string
	_ = h.owner.QueryRow(context.Background(), "SELECT id FROM users WHERE username = $1", name).Scan(&id)
	return id
}

func TestAPIIncidents(t *testing.T) {
	h := setupAPI(t)
	base := "/v1/tenants/" + h.ta + "/incidents"
	good := map[string]any{"title": "Brute force SSH", "severity": "high", "description": "uji"}

	// Viewer hanya membaca.
	if code, b := h.do("POST", base, "zz-api-sub-v", good); code != 403 {
		t.Errorf("viewer membuat insiden: %d %v", code, b)
	}
	if code, b := h.do("GET", base, "zz-api-sub-v", nil); code != 200 || b["can_write"] != false {
		t.Errorf("viewer daftar: %d %v", code, b["can_write"])
	}
	// Analyst A membuat di A, tidak bisa di B.
	code, b := h.do("POST", base, "zz-api-sub-a", good)
	if code != 201 || b["number"] != float64(1) {
		t.Fatalf("analyst A membuat: %d %v", code, b)
	}
	id := b["id"].(string)
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/incidents", "zz-api-sub-a", good); code != 404 {
		t.Errorf("analyst A membuat di B: %d, mau 404", code)
	}
	// Tenant B tidak bisa melihat atau mengubah insiden A, walau id-nya diketahui.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/v1/tenants/" + h.tb + "/incidents/" + id, nil},
		{"PATCH", "/v1/tenants/" + h.tb + "/incidents/" + id, map[string]any{"status": "closed", "severity": "low"}},
	} {
		if code, _ := h.do(c.method, c.path, "zz-api-sub-b", c.body); code != 404 {
			t.Errorf("user B %s insiden A lewat tenant B: %d, mau 404", c.method, code)
		}
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/incidents/"+id+"/notes", "zz-api-sub-b", map[string]any{"body": "x"}); code == 201 {
		t.Error("user B menambah catatan ke insiden A")
	}
	// Viewer tidak bisa mengubah; analyst bisa; assign ke viewer ditolak; assign ke admin boleh.
	patch := func(sub string, body map[string]any) (int, map[string]any) {
		return h.do("PATCH", base+"/"+id, sub, body)
	}
	if code, _ := patch("zz-api-sub-v", map[string]any{"status": "closed", "severity": "high"}); code != 403 {
		t.Errorf("viewer mengubah: %d, mau 403", code)
	}
	if code, b := patch("zz-api-sub-a", map[string]any{"status": "investigating", "severity": "high", "assignee_id": h.userID("zz-api-v")}); code != 400 {
		t.Errorf("assign ke viewer: %d %v, mau 400", code, b)
	}
	if code, b := patch("zz-api-sub-a", map[string]any{"status": "investigating", "severity": "critical", "assignee_id": h.userID("zz-api-admin")}); code != 200 {
		t.Errorf("analyst mengubah: %d %v", code, b)
	}
	if code, _ := patch("zz-api-sub-a", map[string]any{"status": "done", "severity": "high"}); code != 400 {
		t.Errorf("status tak dikenal: %d, mau 400", code)
	}
	if code, _ := patch("zz-api-sub-a", map[string]any{"status": "open", "severity": "high", "tenant_id": h.tb}); code != 400 {
		t.Errorf("field tenant_id harus ditolak: %d", code)
	}
	if code, _ := h.do("POST", base+"/"+id+"/notes", "zz-api-sub-v", map[string]any{"body": "catatan viewer"}); code != 403 {
		t.Errorf("viewer menambah catatan: %d, mau 403", code)
	}
	if code, _ := h.do("POST", base+"/"+id+"/notes", "zz-api-sub-a", map[string]any{"body": "Sumber diblokir di firewall."}); code != 201 {
		t.Errorf("analyst menambah catatan: %d", code)
	}
	// Detail: status, assignee, catatan, dan riwayat (create + update + note) tercatat.
	code, d := h.do("GET", base+"/"+id, "zz-api-sub-v", nil)
	if code != 200 {
		t.Fatalf("viewer membaca detail: %d", code)
	}
	inc := d["incident"].(map[string]any)
	if inc["status"] != "investigating" || inc["severity"] != "critical" || inc["assignee"] != "zz-api-admin" {
		t.Errorf("isi insiden: %v", inc)
	}
	if n := len(d["notes"].([]any)); n != 1 {
		t.Errorf("catatan = %d, mau 1", n)
	}
	actions := []string{}
	for _, x := range d["history"].([]any) {
		actions = append(actions, x.(map[string]any)["action"].(string))
	}
	if len(actions) != 3 || actions[0] != "incident.create" || actions[1] != "incident.update" || actions[2] != "incident.note" {
		t.Errorf("riwayat = %v", actions)
	}
	// Event yang tidak ada di tenant ditolak.
	bad := map[string]any{"title": "dari event", "severity": "low", "event_id": strings.Repeat("a", 64)}
	if code, _ := h.do("POST", base, "zz-api-sub-a", bad); code != 404 {
		t.Errorf("event tak ada: %d, mau 404", code)
	}
	if code, _ := h.do("POST", base, "zz-api-sub-a", map[string]any{"title": "ab", "severity": "low"}); code != 400 {
		t.Errorf("judul terlalu pendek: %d, mau 400", code)
	}
}

func TestAPIWazuh(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	// Dua tenant memakai indexer yang sama; mapping ids tumpang tindih di agent 002.
	if _, err := h.owner.Exec(ctx, `
		INSERT INTO users (oidc_subject, username) VALUES ('zz-api-sub-se','zz-api-se');
		INSERT INTO memberships SELECT t.id, u.id, 'security_engineer' FROM tenants t, users u WHERE t.slug='zz-api-a' AND u.username='zz-api-se';
		INSERT INTO integrations (tenant_id, name, source_type) SELECT id, 'wazuh-'||slug, 'wazuh' FROM tenants WHERE slug LIKE 'zz-api-%';
		INSERT INTO wazuh_pull_sources (integration_id, tenant_id, url, username, password_enc, mapping, agent_ids)
		  SELECT i.id, i.tenant_id, 'https://indexer.zz:9200', 'r', '\x00', 'ids',
		         CASE WHEN t.slug = 'zz-api-a' THEN ARRAY['001','002'] ELSE ARRAY['002','003'] END
		    FROM integrations i JOIN tenants t ON t.id = i.tenant_id WHERE i.name LIKE 'wazuh-zz-api-%';
		INSERT INTO wazuh_agents (integration_id, tenant_id, agent_id, name, status)
		  SELECT s.integration_id, s.tenant_id, '001', 'host-'||t.slug, 'active'
		    FROM wazuh_pull_sources s JOIN tenants t ON t.id = s.tenant_id WHERE t.slug LIKE 'zz-api-%';`); err != nil {
		t.Fatal(err)
	}
	integrations := func(sub, tenant string) (int, map[string]any) {
		return h.do("GET", "/v1/tenants/"+tenant+"/integrations", sub, nil)
	}
	code, b := integrations("zz-api-sub-a", h.ta)
	if code != 200 {
		t.Fatalf("analyst A integrasi: %d", code)
	}
	var wazuhID string
	for _, x := range b["integrations"].([]any) {
		m := x.(map[string]any)
		if m["name"] == "wazuh-zz-api-a" {
			wazuhID = m["id"].(string)
			p := m["pull"].(map[string]any)
			if p["mapping_conflicts"] != float64(1) || p["mapped_agents"] != float64(2) {
				t.Errorf("konflik/agent = %v/%v, mau 1/2", p["mapping_conflicts"], p["mapped_agents"])
			}
			raw, _ := json.Marshal(m)
			if strings.Contains(string(raw), "wazuh-zz-api-b") || strings.Contains(string(raw), "password") {
				t.Errorf("respons membocorkan integrasi tenant lain atau kredensial: %s", raw)
			}
		}
		if m["name"] == "wazuh-zz-api-b" {
			t.Error("integrasi tenant B terlihat oleh analyst A")
		}
	}
	if b["can_manage"] != false {
		t.Error("analyst tidak boleh mengelola integrasi")
	}
	if code, _ := integrations("zz-api-sub-a", h.tb); code != 404 {
		t.Errorf("analyst A integrasi B: %d, mau 404", code)
	}
	testPath := "/v1/tenants/" + h.ta + "/integrations/" + wazuhID + "/test"
	if code, _ := h.do("POST", testPath, "zz-api-sub-a", nil); code != 403 {
		t.Errorf("analyst meminta tes: %d, mau 403", code)
	}
	if code, _ := h.do("POST", testPath, "zz-api-sub-se", nil); code != 202 {
		t.Errorf("security engineer meminta tes: %d, mau 202", code)
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/integrations/"+wazuhID+"/test", "zz-api-sub-b", nil); code != 403 && code != 404 {
		t.Errorf("user B menguji integrasi A lewat tenant B: %d", code)
	}
	var audits int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action='integration.test' AND detail->>'integration_id' = $1", wazuhID).Scan(&audits)
	if audits != 1 {
		t.Errorf("audit integration.test = %d, mau 1", audits)
	}
	code, ag := h.do("GET", "/v1/tenants/"+h.ta+"/wazuh/agents", "zz-api-sub-a", nil)
	if list, _ := ag["agents"].([]any); code != 200 || len(list) != 1 || list[0].(map[string]any)["name"] != "host-zz-api-a" {
		t.Errorf("agent A: %d %v", code, ag)
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/wazuh/agents", "zz-api-sub-a", nil); code != 404 {
		t.Errorf("analyst A agent B: %d, mau 404", code)
	}
}

func TestAPICreate(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	tenant := map[string]any{"slug": "zz-api-new", "name": "Tenant Baru", "retention_days": 90}
	if code, _ := h.do("POST", "/v1/tenants", "zz-api-sub-a", tenant); code != 403 {
		t.Errorf("analyst membuat tenant: %d, mau 403", code)
	}
	if code, b := h.do("POST", "/v1/tenants", "zz-api-sub-admin", tenant); code != 201 || b["id"] == nil {
		t.Fatalf("admin membuat tenant: %d %v", code, b)
	}
	if code, _ := h.do("POST", "/v1/tenants", "zz-api-sub-admin", tenant); code != 409 {
		t.Errorf("slug ganda: %d, mau 409", code)
	}
	for name, body := range map[string]map[string]any{
		"slug besar":   {"slug": "Bad_Slug", "name": "x y"},
		"retensi aneh": {"slug": "zz-api-x", "name": "x y", "retention_days": 5},
		"field asing":  {"slug": "zz-api-x", "name": "x y", "id": "x"},
		"nama 1 huruf": {"slug": "zz-api-x", "name": "x"},
	} {
		if code, _ := h.do("POST", "/v1/tenants", "zz-api-sub-admin", body); code != 400 {
			t.Errorf("%s: %d, mau 400", name, code)
		}
	}

	path := "/v1/tenants/" + h.ta + "/integrations/wazuh"
	good := map[string]any{"name": "Wazuh Prod", "indexer_url": "https://10.20.30.40:9200", "indexer_username": "reader",
		"indexer_password": "Rahasia-Indexer-123", "mapping": "group", "agent_group": "tenant-a",
		"api_url": "https://10.20.30.40:55000", "api_username": "api-reader", "api_password": "Rahasia-API-456"}
	if code, _ := h.do("POST", path, "zz-api-sub-a", good); code != 403 {
		t.Errorf("analyst menambah integrasi: %d, mau 403", code)
	}
	if code, _ := h.do("POST", "/v1/tenants/"+h.tb+"/integrations/wazuh", "zz-api-sub-a", good); code != 404 {
		t.Errorf("analyst A menambah di B: %d, mau 404", code)
	}
	code, b := h.do("POST", path, "zz-api-sub-admin", good)
	if code != 201 {
		t.Fatalf("admin menambah integrasi: %d %v", code, b)
	}
	id := b["id"].(string)
	var enc, apiEnc []byte
	var requested bool
	if err := h.owner.QueryRow(ctx, "SELECT password_enc, api_password_enc, test_requested_at IS NOT NULL FROM wazuh_pull_sources WHERE integration_id = $1", id).
		Scan(&enc, &apiEnc, &requested); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), "Rahasia") || strings.Contains(string(apiEnc), "Rahasia") {
		t.Fatal("password tersimpan polos")
	}
	if pw, err := h.box.Open(enc, id); err != nil || string(pw) != "Rahasia-Indexer-123" {
		t.Errorf("password indexer tidak bisa dibuka: %v", err)
	}
	if _, err := h.box.Open(apiEnc, id); err == nil {
		t.Error("password API tidak boleh bisa dibuka dengan context indexer")
	}
	if !requested {
		t.Error("tes koneksi pertama tidak diminta")
	}
	var leaked int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action='integration.create' AND detail::text LIKE '%Rahasia%'").Scan(&leaked)
	if leaked != 0 {
		t.Error("password masuk audit log")
	}
	bad := func(change map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range good {
			out[k] = v
		}
		out["name"] = "Wazuh lain"
		for k, v := range change {
			if v == nil {
				delete(out, k)
			} else {
				out[k] = v
			}
		}
		return out
	}
	for name, c := range map[string]struct {
		body map[string]any
		code string
	}{
		"indexer loopback":    {bad(map[string]any{"indexer_url": "http://127.0.0.1:19200"}), "blocked_address:indexer_url"},
		"indexer localhost":   {bad(map[string]any{"indexer_url": "http://localhost:19200"}), "blocked_address:indexer_url"},
		"api metadata cloud":  {bad(map[string]any{"api_url": "http://169.254.169.254"}), "blocked_address:api_url"},
		"url dengan path":     {bad(map[string]any{"indexer_url": "https://10.0.0.1:9200/_search"}), "invalid:indexer_url"},
		"url berkredensial":   {bad(map[string]any{"indexer_url": "https://u:p@10.0.0.1:9200"}), "invalid:indexer_url"},
		"group tanpa api":     {bad(map[string]any{"api_url": nil, "api_username": nil, "api_password": nil}), "invalid:group_requires_api"},
		"id agent aneh":       {bad(map[string]any{"mapping": "ids", "agent_ids": []string{"1"}}), "invalid:agent_ids"},
		"ca bukan sertifikat": {bad(map[string]any{"ca_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}), "invalid:ca_pem"},
	} {
		if code, b := h.do("POST", path, "zz-api-sub-admin", c.body); code != 400 || b["error"] != c.code {
			t.Errorf("%s: %d %v, mau 400 %s", name, code, b, c.code)
		}
	}
	if code, _ := h.do("POST", path, "zz-api-sub-admin", good); code != 409 {
		t.Errorf("nama integrasi ganda: %d, mau 409", code)
	}
}

func TestAPICrud(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	base := "/v1/tenants/" + h.ta + "/integrations"
	good := map[string]any{"name": "Wazuh CRUD", "indexer_url": "https://10.20.30.40:9200", "indexer_username": "reader",
		"indexer_password": "Rahasia-1", "mapping": "ids", "agent_ids": []string{"001", "002"}}
	code, b := h.do("POST", base+"/wazuh", "zz-api-sub-admin", good)
	if code != 201 {
		t.Fatalf("buat: %d %v", code, b)
	}
	id := b["id"].(string)
	var before []byte
	_ = h.owner.QueryRow(ctx, "SELECT password_enc FROM wazuh_pull_sources WHERE integration_id=$1", id).Scan(&before)

	// Baca konfigurasi: tanpa password.
	code, c := h.do("GET", base+"/"+id, "zz-api-sub-a", nil)
	if code != 200 || c["config"].(map[string]any)["indexer_username"] != "reader" {
		t.Fatalf("baca: %d %v", code, c)
	}
	if raw, _ := json.Marshal(c); strings.Contains(string(raw), "Rahasia") || strings.Contains(string(raw), "password\"") {
		t.Errorf("konfigurasi membocorkan password: %s", raw)
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/integrations/"+id, "zz-api-sub-b", nil); code != 404 {
		t.Errorf("user B membaca integrasi A: %d", code)
	}

	// Ubah tanpa mengisi password: password lama tetap, checkpoint diulang karena URL berubah.
	_, _ = h.owner.Exec(ctx, `UPDATE wazuh_pull_sources SET checkpoint='[1,"x"]' WHERE integration_id=$1`, id)
	upd := map[string]any{"name": "Wazuh CRUD 2", "indexer_url": "https://10.20.30.41:9200", "indexer_username": "reader2",
		"mapping": "all", "ca_mode": "keep", "api_mode": "keep"}
	if code, _ := h.do("PUT", base+"/"+id+"/wazuh", "zz-api-sub-a", upd); code != 403 {
		t.Errorf("analyst mengubah: %d, mau 403", code)
	}
	if code, b := h.do("PUT", base+"/"+id+"/wazuh", "zz-api-sub-admin", upd); code != 200 {
		t.Fatalf("admin mengubah: %d %v", code, b)
	}
	var after []byte
	var cp *string
	var name string
	_ = h.owner.QueryRow(ctx, "SELECT s.password_enc, s.checkpoint::text, i.name FROM wazuh_pull_sources s JOIN integrations i ON i.id=s.integration_id WHERE s.integration_id=$1", id).Scan(&after, &cp, &name)
	if string(after) != string(before) || cp != nil || name != "Wazuh CRUD 2" {
		t.Errorf("setelah ubah: password sama=%v checkpoint=%v nama=%s", string(after) == string(before), cp, name)
	}
	if code, b := h.do("PUT", base+"/"+id+"/wazuh", "zz-api-sub-admin", map[string]any{"name": "x y", "indexer_url": "http://127.0.0.1:9200",
		"indexer_username": "r", "mapping": "all", "ca_mode": "keep", "api_mode": "keep"}); code != 400 || b["error"] != "blocked_address:indexer_url" {
		t.Errorf("ubah ke loopback: %d %v", code, b)
	}

	// Nonaktifkan, lalu hapus dengan konfirmasi nama.
	if code, _ := h.do("POST", base+"/"+id+"/enabled", "zz-api-sub-admin", map[string]any{"enabled": false}); code != 200 {
		t.Errorf("nonaktifkan: %d", code)
	}
	var enabled bool
	_ = h.owner.QueryRow(ctx, "SELECT enabled FROM integrations WHERE id=$1", id).Scan(&enabled)
	if enabled {
		t.Error("integrasi masih aktif")
	}
	if code, b := h.do("DELETE", base+"/"+id, "zz-api-sub-admin", map[string]any{"confirm": "salah"}); code != 400 || b["error"] != "confirm_mismatch" {
		t.Errorf("hapus dengan konfirmasi salah: %d %v", code, b)
	}
	if code, _ := h.do("DELETE", "/v1/tenants/"+h.tb+"/integrations/"+id, "zz-api-sub-admin", map[string]any{"confirm": "Wazuh CRUD 2"}); code != 404 {
		t.Errorf("hapus integrasi A lewat tenant B: %d, mau 404", code)
	}
	if code, _ := h.do("DELETE", base+"/"+id, "zz-api-sub-admin", map[string]any{"confirm": "Wazuh CRUD 2"}); code != 200 {
		t.Errorf("hapus: %d", code)
	}

	// Tenant: ubah nama (analyst ditolak), hapus hanya Platform Admin dengan slug.
	if code, _ := h.do("PATCH", "/v1/tenants/"+h.ta, "zz-api-sub-a", map[string]any{"name": "Nama Baru"}); code != 403 {
		t.Errorf("analyst ubah tenant: %d, mau 403", code)
	}
	if code, _ := h.do("PATCH", "/v1/tenants/"+h.ta, "zz-api-sub-admin", map[string]any{"name": "Nama Baru"}); code != 200 {
		t.Errorf("admin ubah tenant: %d", code)
	}
	if code, b := h.do("DELETE", "/v1/tenants/"+h.tb, "zz-api-sub-admin", map[string]any{"confirm": "zz-api-a"}); code != 400 || b["error"] != "confirm_mismatch" {
		t.Errorf("hapus tenant slug salah: %d %v", code, b)
	}
	if code, _ := h.do("DELETE", "/v1/tenants/"+h.tb, "zz-api-sub-b", map[string]any{"confirm": "zz-api-b"}); code != 403 {
		t.Errorf("analyst B hapus tenant: %d, mau 403", code)
	}
	if code, _ := h.do("DELETE", "/v1/tenants/"+h.tb, "zz-api-sub-admin", map[string]any{"confirm": "zz-api-b"}); code != 200 {
		t.Fatalf("admin hapus tenant B")
	}
	if code, b := h.do("GET", "/v1/me", "zz-api-sub-admin", nil); code != 200 || tenantSlugs(b)["zz-api-b"] {
		t.Errorf("tenant terhapus masih terlihat: %v", tenantSlugs(b))
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/incidents", "zz-api-sub-b", nil); code != 404 {
		t.Errorf("anggota tenant terhapus masih bisa akses: %d", code)
	}
}
