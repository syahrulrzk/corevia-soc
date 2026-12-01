package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBlocked(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1": true, "::1": true, "0.0.0.0": true, "0.1.2.3": true, "169.254.169.254": true, "fe80::1": true, "224.0.0.1": true,
		"10.0.0.5": false, "172.16.19.10": false, "192.168.1.20": false, "203.0.113.7": false, "2001:db8::1": false,
	}
	for s, want := range cases {
		if got := Blocked(net.ParseIP(s), false); got != want {
			t.Errorf("%s: blocked=%v, mau %v", s, got, want)
		}
	}
	if Blocked(net.ParseIP("127.0.0.1"), true) {
		t.Error("loopback harus boleh bila diizinkan")
	}
	if !Blocked(net.ParseIP("169.254.169.254"), true) {
		t.Error("metadata cloud tetap diblokir walau loopback diizinkan")
	}
}

func TestDialBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{DialContext: DialContext(false)}}
	// "localhost" di-resolve dulu; blokir tetap berlaku pada IP hasil resolve.
	for _, u := range []string{srv.URL, "http://localhost:" + srv.Listener.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):]} {
		_, err := c.Get(u)
		if err == nil || !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err=%v, mau ErrBlocked", u, err)
		}
	}
	ok := &http.Client{Transport: &http.Transport{DialContext: DialContext(true)}}
	if _, err := ok.Get(srv.URL); err != nil {
		t.Errorf("loopback diizinkan: %v", err)
	}
	_ = context.Background()
}
