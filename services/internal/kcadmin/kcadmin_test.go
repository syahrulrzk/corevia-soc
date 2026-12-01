package kcadmin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fake(t *testing.T) (*Client, *int) {
	tokens := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/realms/corevia/protocol/openid-connect/token":
			if r.FormValue("client_secret") != "s3cret" || r.FormValue("grant_type") != "client_credentials" {
				w.WriteHeader(401)
				return
			}
			tokens++
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
		case r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(401)
		case r.Method == "GET" && r.URL.Path == "/admin/realms/corevia/users":
			// Keycloak mencocokkan email secara case-insensitive; respons bisa memuat beberapa user.
			_ = json.NewEncoder(w).Encode([]map[string]string{{"id": "11111111-1111-4111-8111-111111111111", "email": "other@x.test"},
				{"id": "22222222-2222-4222-8222-222222222222", "email": "Ada@X.test"}})
		case r.Method == "POST" && r.URL.Path == "/admin/realms/corevia/users":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["email"] == "dup@x.test" {
				w.WriteHeader(409)
				return
			}
			w.Header().Set("Location", "http://kc/admin/realms/corevia/users/33333333-3333-4333-8333-333333333333")
			w.WriteHeader(201)
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/admin/realms/corevia/users/"):
			w.WriteHeader(204)
		default:
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "corevia", "corevia-admin", "s3cret"), &tokens
}

func TestClient(t *testing.T) {
	c, tokens := fake(t)
	ctx := context.Background()
	if id, err := c.FindByEmail(ctx, "ada@x.test"); err != nil || id != "22222222-2222-4222-8222-222222222222" {
		t.Errorf("FindByEmail = %q, %v", id, err)
	}
	if id, err := c.FindByEmail(ctx, "nobody@x.test"); err != nil || id != "" {
		t.Errorf("FindByEmail tidak ada = %q, %v", id, err)
	}
	if id, err := c.Create(ctx, "new@x.test", TempPassword()); err != nil || id != "33333333-3333-4333-8333-333333333333" {
		t.Errorf("Create = %q, %v", id, err)
	}
	if _, err := c.Create(ctx, "dup@x.test", TempPassword()); !errors.Is(err, ErrExists) {
		t.Errorf("Create duplikat: %v, mau ErrExists", err)
	}
	if err := c.Delete(ctx, "33333333-3333-4333-8333-333333333333"); err != nil {
		t.Errorf("Delete: %v", err)
	}
	if err := c.Delete(ctx, "../../master"); err == nil {
		t.Error("Delete id tidak valid diterima")
	}
	if *tokens != 1 {
		t.Errorf("token diminta %d kali, mau 1 (cache)", *tokens)
	}
	c.Secret = "salah"
	c.token = ""
	if _, err := c.FindByEmail(ctx, "a@x.test"); err == nil {
		t.Error("secret salah tidak gagal")
	}
}

func TestTempPassword(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		p := TempPassword()
		if len(p) != 16 || strings.ContainsAny(p, "0O1lI") || seen[p] {
			t.Fatalf("password sementara buruk: %q", p)
		}
		seen[p] = true
	}
}
