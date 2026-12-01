package main

import (
	"context"
	"strings"
	"testing"

	"corevia/services/internal/kcadmin"
)

// fakeKC meniru Keycloak Admin API: akun disimpan di map.
type fakeKC struct {
	accounts map[string]string // email -> id
	deleted  []string
	n        int
}

func (f *fakeKC) FindByEmail(_ context.Context, email string) (string, error) {
	return f.accounts[email], nil
}
func (f *fakeKC) Create(_ context.Context, email, pw string) (string, error) {
	if _, ok := f.accounts[email]; ok {
		return "", kcadmin.ErrExists
	}
	if len(pw) < 12 {
		panic("password sementara terlalu pendek")
	}
	f.n++
	id := "00000000-0000-4000-8000-" + strings.Repeat("0", 11) + string(rune('0'+f.n))
	f.accounts[email] = id
	return id, nil
}
func (f *fakeKC) Delete(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	for e, x := range f.accounts {
		if x == id {
			delete(f.accounts, e)
		}
	}
	return nil
}

func TestAPIMembers(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	kc := &fakeKC{accounts: map[string]string{"zz-api-linked@corevia.test": "00000000-0000-4000-8000-0000000000aa"}}
	h.srv.kc = kc
	if _, err := h.owner.Exec(ctx, `
		INSERT INTO users (oidc_subject, username) VALUES ('zz-api-sub-ta','zz-api-ta');
		INSERT INTO memberships SELECT t.id, u.id, 'tenant_admin' FROM tenants t, users u WHERE t.slug='zz-api-a' AND u.username='zz-api-ta';`); err != nil {
		t.Fatal(err)
	}
	var taID, analystID, bID string
	_ = h.owner.QueryRow(ctx, "SELECT id FROM users WHERE username='zz-api-ta'").Scan(&taID)
	_ = h.owner.QueryRow(ctx, "SELECT id FROM users WHERE username='zz-api-a'").Scan(&analystID)
	_ = h.owner.QueryRow(ctx, "SELECT id FROM users WHERE username='zz-api-b'").Scan(&bID)
	base := "/v1/tenants/" + h.ta + "/members"

	// Daftar: anggota boleh melihat, hanya tenant admin yang boleh mengelola; tenant lain 404.
	if code, b := h.do("GET", base, "zz-api-sub-a", nil); code != 200 || b["can_manage"] != false || len(b["members"].([]any)) != 3 {
		t.Errorf("analyst daftar anggota: %d %v", code, b)
	}
	if code, b := h.do("GET", base, "zz-api-sub-ta", nil); code != 200 || b["can_manage"] != true || b["can_invite"] != true {
		t.Errorf("tenant admin daftar anggota: %d %v", code, b)
	}
	if code, _ := h.do("GET", "/v1/tenants/"+h.tb+"/members", "zz-api-sub-ta", nil); code != 404 {
		t.Errorf("tenant admin A melihat anggota B: %d, mau 404", code)
	}

	// Analyst tidak boleh mengundang, dan Keycloak tidak boleh tersentuh.
	if code, _ := h.do("POST", base, "zz-api-sub-a", map[string]string{"email": "zz-api-x@corevia.test", "role": "viewer"}); code != 403 {
		t.Errorf("analyst mengundang: %d, mau 403", code)
	}
	if len(kc.accounts) != 1 {
		t.Errorf("akun Keycloak dibuat walau tidak berhak: %v", kc.accounts)
	}
	for name, body := range map[string]map[string]string{
		"email": {"email": "bukan-email", "role": "viewer"},
		"role":  {"email": "zz-api-x@corevia.test", "role": "platform_admin"},
	} {
		if code, _ := h.do("POST", base, "zz-api-sub-ta", body); code != 400 {
			t.Errorf("undang %s tidak valid: %d, mau 400", name, code)
		}
	}

	// User baru: akun dibuat, password sementara dikembalikan sekali, audit tanpa password.
	code, b := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": " ZZ-API-New@Corevia.test ", "role": "soc_analyst"})
	pw, _ := b["temporary_password"].(string)
	if code != 201 || b["status"] != "created" || len(pw) < 12 {
		t.Fatalf("undang user baru: %d %v", code, b)
	}
	var role, detail string
	_ = h.owner.QueryRow(ctx, `SELECT m.role FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.username = 'zz-api-new@corevia.test' AND m.tenant_id = $1`, h.ta).Scan(&role)
	_ = h.owner.QueryRow(ctx, `SELECT detail::text FROM audit_log WHERE action = 'user.invite' AND tenant_id = $1`, h.ta).Scan(&detail)
	if role != "soc_analyst" || !strings.Contains(detail, "zz-api-new@corevia.test") || strings.Contains(detail, pw) {
		t.Errorf("user baru: role=%q audit=%q", role, detail)
	}
	// Undang lagi email yang sama: sudah anggota -> 409.
	if code, _ := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": "zz-api-new@corevia.test", "role": "viewer"}); code != 409 {
		t.Errorf("undang ulang: %d, mau 409", code)
	}
	// Akun Keycloak yang sudah ada dipakai (tanpa password baru).
	if code, b := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": "zz-api-linked@corevia.test", "role": "viewer"}); code != 201 || b["status"] != "linked" || b["temporary_password"] != nil {
		t.Errorf("tautkan akun yang ada: %d %v", code, b)
	}
	// User COREVIA dari tenant lain cukup ditambahkan.
	if code, b := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": "zz-api-b", "role": "viewer"}); code != 400 {
		t.Errorf("username bukan email: %d %v", code, b)
	}
	if _, err := h.owner.Exec(ctx, "UPDATE users SET username = 'zz-api-b@corevia.test' WHERE id = $1", bID); err != nil {
		t.Fatal(err)
	}
	if code, b := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": "zz-api-b@corevia.test", "role": "viewer"}); code != 201 || b["status"] != "added" {
		t.Errorf("tambah user terdaftar: %d %v", code, b)
	}

	// Ubah role dan cabut akses.
	if code, _ := h.do("PATCH", base+"/"+analystID, "zz-api-sub-a", map[string]string{"role": "viewer"}); code != 403 {
		t.Errorf("analyst ubah role: %d, mau 403", code)
	}
	if code, _ := h.do("PATCH", base+"/"+taID, "zz-api-sub-ta", map[string]string{"role": "viewer"}); code != 403 {
		t.Errorf("ubah role sendiri: %d, mau 403", code)
	}
	if code, _ := h.do("PATCH", base+"/"+analystID, "zz-api-sub-ta", map[string]string{"role": "security_engineer"}); code != 200 {
		t.Errorf("ubah role analyst: %d", code)
	}
	_ = h.owner.QueryRow(ctx, "SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2", h.ta, analystID).Scan(&role)
	if role != "security_engineer" {
		t.Errorf("role = %q", role)
	}
	if code, _ := h.do("PATCH", "/v1/tenants/"+h.tb+"/members/"+bID, "zz-api-sub-ta", map[string]string{"role": "tenant_admin"}); code != 404 {
		t.Errorf("tenant admin A ubah anggota B: %d, mau 404", code)
	}
	if code, _ := h.do("DELETE", base+"/"+taID, "zz-api-sub-ta", nil); code != 403 {
		t.Errorf("cabut akses sendiri: %d, mau 403", code)
	}
	if _, err := h.owner.Exec(ctx, `INSERT INTO incidents (tenant_id, title, severity, assignee_id, created_by) VALUES ($1, 'zz insiden', 'low', $2, $3)`, h.ta, analystID, taID); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.do("DELETE", base+"/"+analystID, "zz-api-sub-ta", nil); code != 200 {
		t.Errorf("cabut akses analyst: %d", code)
	}
	var left, assigned int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM memberships WHERE tenant_id = $1 AND user_id = $2", h.ta, analystID).Scan(&left)
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM incidents WHERE tenant_id = $1 AND assignee_id = $2", h.ta, analystID).Scan(&assigned)
	if left != 0 || assigned != 0 {
		t.Errorf("setelah dicabut: membership=%d insiden ditugaskan=%d", left, assigned)
	}
	if code, _ := h.do("DELETE", base+"/"+analystID, "zz-api-sub-ta", nil); code != 404 {
		t.Errorf("cabut dua kali: %d, mau 404", code)
	}
	var audits int
	_ = h.owner.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action IN ('member.add','member.role','member.remove','user.invite')", h.ta).Scan(&audits)
	if audits != 5 {
		t.Errorf("audit anggota = %d, mau 5", audits)
	}

	// Tanpa service account Keycloak: undang user baru dinonaktifkan.
	h.srv.kc = nil
	if code, b := h.do("POST", base, "zz-api-sub-ta", map[string]string{"email": "zz-api-off@corevia.test", "role": "viewer"}); code != 503 || b["error"] != "invite_disabled" {
		t.Errorf("tanpa keycloak: %d %v", code, b)
	}
}

func TestAPIMemberInviteRollback(t *testing.T) {
	h := setupAPI(t)
	ctx := context.Background()
	kc := &fakeKC{accounts: map[string]string{}}
	h.srv.kc = kc
	// Subject hasil fakeKC berikutnya sudah dipakai user lain -> insert di database gagal (23505).
	if _, err := h.owner.Exec(ctx, `INSERT INTO users (oidc_subject, username) VALUES ('00000000-0000-4000-8000-000000000001', 'zz-api-taken')`); err != nil {
		t.Fatal(err)
	}
	code, _ := h.do("POST", "/v1/tenants/"+h.ta+"/members", "zz-api-sub-admin", map[string]string{"email": "zz-api-rb@corevia.test", "role": "viewer"})
	if code != 409 || len(kc.deleted) != 1 || len(kc.accounts) != 0 {
		t.Errorf("rollback: %d deleted=%v accounts=%v", code, kc.deleted, kc.accounts)
	}
}
