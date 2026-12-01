// Package netguard mencegah koneksi keluar (Wazuh indexer/API yang URL-nya diisi user) ke alamat
// internal COREVIA: loopback (OpenSearch, PostgreSQL, Redis lokal) dan link-local (metadata cloud).
// Dicek pada IP hasil resolve saat dial, sehingga tidak bisa diakali lewat DNS.
// Alamat privat (LAN) tetap diizinkan karena server Wazuh pelanggan biasanya di jaringan privat.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("alamat tujuan diblokir")

// AllowLoopback hanya untuk uji development (WAZUH_ALLOW_LOOPBACK=1).
func AllowLoopback() bool { return os.Getenv("WAZUH_ALLOW_LOOPBACK") == "1" }

// WAZUH_DENY_CIDRS: alamat infrastruktur COREVIA lain yang juga diblokir (mis. "10.20.0.0/24,10.20.1.5/32").
var denied = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range strings.Split(os.Getenv("WAZUH_DENY_CIDRS"), ",") {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func Blocked(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	for _, n := range denied {
		if n.Contains(ip) {
			return true
		}
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 { // 0.0.0.0/8
		return true
	}
	return ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast()
}

// DialContext untuk http.Transport.
func DialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if Blocked(net.ParseIP(host), allowLoopback) {
				return fmt.Errorf("%w: %s", ErrBlocked, host)
			}
			return nil
		}}
	return d.DialContext
}
