// Package secret mengenkripsi kredensial integrasi (AES-256-GCM).
// Kunci dari INTEGRATION_SECRET_KEY (hex 32 byte), hanya dimiliki worker dan ingestctl, tidak oleh web.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

type Box struct{ aead cipher.AEAD }

func New(hexKey string) (*Box, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("INTEGRATION_SECRET_KEY harus hex 32 byte")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

// Seal mengikat ciphertext ke context (mis. id integrasi) supaya tidak bisa dipindah ke baris lain.
func (b *Box) Seal(plain []byte, context string) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, []byte(context)), nil
}

func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n+b.aead.Overhead() {
		return nil, errors.New("ciphertext terlalu pendek")
	}
	plain, err := b.aead.Open(nil, sealed[:n], sealed[n:], []byte(context))
	if err != nil {
		return nil, errors.New("kredensial tidak bisa dibuka (kunci atau integrasi salah)")
	}
	return plain, nil
}
