// Package kcadmin membuat akun login di Keycloak lewat Admin REST API.
// Memakai service account client terpisah (corevia-admin) yang hanya punya role realm-management
// view-users dan manage-users di realm COREVIA, bukan akun admin master.
package kcadmin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var idPattern = regexp.MustCompile(`^[0-9a-f-]{36}$`)

// ErrExists: username/email sudah dipakai akun Keycloak lain (balapan antara cari dan buat).
var ErrExists = errors.New("akun sudah ada")

type Client struct {
	Base, Realm, ClientID, Secret string
	HTTP                          *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

func New(base, realm, clientID, secret string) *Client {
	return &Client{Base: strings.TrimSuffix(base, "/"), Realm: realm, ClientID: clientID, Secret: secret,
		HTTP: &http.Client{Timeout: 10 * time.Second}}
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expires) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/realms/"+url.PathEscape(c.Realm)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("token keycloak: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token keycloak: status %d", res.StatusCode)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&t); err != nil || t.AccessToken == "" {
		return "", errors.New("token keycloak: respons tidak valid")
	}
	c.token = t.AccessToken
	c.expires = time.Now().Add(time.Duration(max(t.ExpiresIn-30, 5)) * time.Second)
	return c.token, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+"/admin/realms/"+url.PathEscape(c.Realm)+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTP.Do(req)
}

// FindByEmail mengembalikan id akun dengan email persis ini, atau "" jika tidak ada.
func (c *Client) FindByEmail(ctx context.Context, email string) (string, error) {
	res, err := c.do(ctx, http.MethodGet, "/users?exact=true&briefRepresentation=true&email="+url.QueryEscape(email), nil)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cari user keycloak: status %d", res.StatusCode)
	}
	var users []struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&users); err != nil {
		return "", errors.New("cari user keycloak: respons tidak valid")
	}
	for _, u := range users {
		if strings.EqualFold(u.Email, email) && idPattern.MatchString(u.ID) {
			return u.ID, nil
		}
	}
	return "", nil
}

// Create membuat akun (email = username) dengan password sementara yang wajib diganti saat login pertama.
func (c *Client) Create(ctx context.Context, email, tempPassword string) (string, error) {
	res, err := c.do(ctx, http.MethodPost, "/users", map[string]any{
		"username": email, "email": email, "enabled": true, "emailVerified": true,
		"requiredActions": []string{"UPDATE_PASSWORD"},
		"credentials":     []map[string]any{{"type": "password", "value": tempPassword, "temporary": true}},
	})
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	switch res.StatusCode {
	case http.StatusCreated:
	case http.StatusConflict:
		return "", ErrExists
	default:
		return "", fmt.Errorf("buat user keycloak: status %d", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	if !idPattern.MatchString(id) {
		return "", errors.New("buat user keycloak: id tidak valid")
	}
	return id, nil
}

// Delete dipakai untuk membatalkan Create jika pencatatan di database gagal.
func (c *Client) Delete(ctx context.Context, id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("id tidak valid")
	}
	res, err := c.do(ctx, http.MethodDelete, "/users/"+id, nil)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusNotFound {
		return fmt.Errorf("hapus user keycloak: status %d", res.StatusCode)
	}
	return nil
}

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// TempPassword: 16 karakter acak (sekitar 93 bit), tanpa karakter yang mudah tertukar.
func TempPassword() string {
	b := make([]byte, 16)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}
