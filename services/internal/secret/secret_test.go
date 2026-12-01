package secret

import (
	"strings"
	"testing"
)

func TestRoundTripAndBinding(t *testing.T) {
	b, err := New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := b.Seal([]byte("rahasia"), "integrasi-1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open(sealed, "integrasi-1"); err != nil || string(got) != "rahasia" {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := b.Open(sealed, "integrasi-2"); err == nil {
		t.Fatal("ciphertext harus terikat ke integrasinya")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(sealed, "integrasi-1"); err == nil {
		t.Fatal("ciphertext yang diubah harus ditolak")
	}
}

func TestBadKey(t *testing.T) {
	for _, k := range []string{"", "zz", strings.Repeat("ab", 16)} {
		if _, err := New(k); err == nil {
			t.Errorf("kunci %q harus ditolak", k)
		}
	}
}
