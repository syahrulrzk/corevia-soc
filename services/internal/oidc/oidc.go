// Package oidc memverifikasi access token Keycloak (JWT RS256) dengan kunci dari JWKS.
// Sengaja minimal dan ketat: hanya RS256, kunci RSA >= 2048 bit, issuer dan azp wajib cocok.
package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	skew          = 30 * time.Second
	refetchMinGap = 30 * time.Second
	maxToken      = 16 << 10
)

var ErrInvalid = errors.New("token tidak valid")

type Claims struct {
	Subject string `json:"sub"`
	Issuer  string `json:"iss"`
	AZP     string `json:"azp"`
	Type    string `json:"typ"`
	Exp     int64  `json:"exp"`
	Nbf     int64  `json:"nbf"`
	Iat     int64  `json:"iat"`
}

type Verifier struct {
	Issuer, ClientID, JWKSURL string
	HTTP                      *http.Client
	Now                       func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func NewVerifier(issuer, clientID, jwksURL string) *Verifier {
	return &Verifier{Issuer: issuer, ClientID: clientID, JWKSURL: jwksURL,
		HTTP: &http.Client{Timeout: 10 * time.Second}, Now: time.Now}
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Verify mengembalikan klaim jika token sah. Semua kegagalan dilaporkan sebagai ErrInvalid (dibungkus).
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	var c Claims
	if len(token) > maxToken {
		return c, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, ErrInvalid
	}
	rawHeader, err1 := b64(parts[0])
	rawPayload, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return c, ErrInvalid
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(rawHeader, &header) != nil || header.Alg != "RS256" || header.Kid == "" {
		return c, fmt.Errorf("%w: alg/kid", ErrInvalid)
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return c, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return c, fmt.Errorf("%w: tanda tangan", ErrInvalid)
	}
	if json.Unmarshal(rawPayload, &c) != nil {
		return c, ErrInvalid
	}
	now := v.Now()
	switch {
	case c.Issuer != v.Issuer:
		return c, fmt.Errorf("%w: issuer", ErrInvalid)
	case c.AZP != v.ClientID:
		return c, fmt.Errorf("%w: azp", ErrInvalid)
	case c.Type != "Bearer": // menolak ID token dan refresh token
		return c, fmt.Errorf("%w: typ", ErrInvalid)
	case c.Subject == "":
		return c, fmt.Errorf("%w: sub", ErrInvalid)
	case c.Exp == 0 || now.After(time.Unix(c.Exp, 0).Add(skew)):
		return c, fmt.Errorf("%w: kedaluwarsa", ErrInvalid)
	case c.Nbf != 0 && now.Add(skew).Before(time.Unix(c.Nbf, 0)):
		return c, fmt.Errorf("%w: nbf", ErrInvalid)
	case c.Iat != 0 && now.Add(skew).Before(time.Unix(c.Iat, 0)):
		return c, fmt.Errorf("%w: iat", ErrInvalid)
	}
	return c, nil
}

func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k := v.keys[kid]; k != nil {
		return k, nil
	}
	// kid baru (rotasi kunci) memicu ambil ulang, dibatasi supaya token sampah tidak membanjiri Keycloak.
	if !v.fetched.IsZero() && v.Now().Sub(v.fetched) < refetchMinGap {
		return nil, fmt.Errorf("%w: kid tidak dikenal", ErrInvalid)
	}
	keys, err := v.fetch(ctx)
	v.fetched = v.Now()
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err) // bukan ErrInvalid: masalah server, bukan token
	}
	v.keys = keys
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("%w: kid tidak dikenal", ErrInvalid)
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", v.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid, Kty, Use, Alg, N, E string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") || k.Kid == "" {
			continue
		}
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("tidak ada kunci RS256")
	}
	return out, nil
}
