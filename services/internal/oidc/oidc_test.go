package oidc

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var enc = base64.RawURLEncoding

type fixture struct {
	key   *rsa.PrivateKey
	v     *Verifier
	now   time.Time
	calls int
}

func setup(t *testing.T) *fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{key: key, now: time.Unix(1_800_000_000, 0)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "k1", "kty": "RSA", "use": "sig", "alg": "RS256",
			"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(srv.Close)
	f.v = NewVerifier("https://kc/realms/corevia", "corevia-web", srv.URL)
	f.v.Now = func() time.Time { return f.now }
	return f
}

func (f *fixture) claims() map[string]any {
	return map[string]any{"iss": "https://kc/realms/corevia", "azp": "corevia-web", "typ": "Bearer", "sub": "u1",
		"exp": f.now.Add(5 * time.Minute).Unix(), "iat": f.now.Unix()}
}

func (f *fixture) sign(header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	d := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, d[:])
	return input + "." + enc.EncodeToString(sig)
}

func (f *fixture) token(mutate func(map[string]any)) string {
	c := f.claims()
	if mutate != nil {
		mutate(c)
	}
	return f.sign(map[string]any{"alg": "RS256", "kid": "k1"}, c)
}

func TestValid(t *testing.T) {
	f := setup(t)
	c, err := f.v.Verify(context.Background(), f.token(nil))
	if err != nil || c.Subject != "u1" {
		t.Fatalf("claims=%+v err=%v", c, err)
	}
	// Kunci di-cache.
	_, _ = f.v.Verify(context.Background(), f.token(nil))
	if f.calls != 1 {
		t.Fatalf("jwks diambil %d kali", f.calls)
	}
}

func TestRejects(t *testing.T) {
	f := setup(t)
	cases := map[string]string{
		"issuer lain":   f.token(func(c map[string]any) { c["iss"] = "https://evil/realms/corevia" }),
		"client lain":   f.token(func(c map[string]any) { c["azp"] = "other" }),
		"id token":      f.token(func(c map[string]any) { c["typ"] = "ID" }),
		"tanpa sub":     f.token(func(c map[string]any) { delete(c, "sub") }),
		"tanpa exp":     f.token(func(c map[string]any) { delete(c, "exp") }),
		"kedaluwarsa":   f.token(func(c map[string]any) { c["exp"] = f.now.Add(-time.Minute).Unix() }),
		"belum berlaku": f.token(func(c map[string]any) { c["nbf"] = f.now.Add(time.Hour).Unix() }),
		"alg none":      f.sign(map[string]any{"alg": "none", "kid": "k1"}, f.claims()),
		"kid lain":      f.sign(map[string]any{"alg": "RS256", "kid": "k2"}, f.claims()),
		"sampah":        "a.b.c",
		"kosong":        "",
	}
	// HS256 dengan "kunci publik" sebagai secret (serangan algorithm confusion).
	h, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "k1"})
	c, _ := json.Marshal(f.claims())
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	m := hmac.New(sha256.New, f.key.N.Bytes())
	m.Write([]byte(input))
	cases["hs256"] = input + "." + enc.EncodeToString(m.Sum(nil))
	// Payload diubah setelah ditandatangani.
	good := f.token(nil)
	forged, _ := json.Marshal(map[string]any{"iss": "https://kc/realms/corevia", "azp": "corevia-web", "typ": "Bearer", "sub": "admin", "exp": f.now.Add(time.Hour).Unix()})
	first := good[:strings.IndexByte(good, '.')]
	sig := good[strings.LastIndexByte(good, '.')+1:]
	cases["payload diubah"] = first + "." + enc.EncodeToString(forged) + "." + sig

	for name, tok := range cases {
		if _, err := f.v.Verify(context.Background(), tok); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, mau ErrInvalid", name, err)
		}
	}
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	f := setup(t)
	bad := f.sign(map[string]any{"alg": "RS256", "kid": "zz"}, f.claims())
	for i := 0; i < 5; i++ {
		_, _ = f.v.Verify(context.Background(), bad)
	}
	if f.calls != 1 {
		t.Fatalf("jwks diambil %d kali, mau 1", f.calls)
	}
	f.now = f.now.Add(time.Minute)
	_, _ = f.v.Verify(context.Background(), bad)
	if f.calls != 2 {
		t.Fatalf("setelah jeda jwks harus diambil ulang, calls=%d", f.calls)
	}
}
