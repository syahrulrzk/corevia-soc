// Package wazuhapi membaca metadata agent dari Wazuh server API (manager, biasanya port 55000).
// Hanya endpoint baca. Akun API sebaiknya role read-only (mis. agents_read).
package wazuhapi

import (
	"bytes"
	"context"
	"corevia/services/internal/netguard"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	pageSize  = 500
	maxAgents = 5000
)

type Config struct {
	URL, Username, Password string
	CAPEM                   string
	Insecure                bool
}

type Agent struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	IP            string   `json:"ip,omitempty"`
	Status        string   `json:"status"`
	OSName        string   `json:"os_name,omitempty"`
	OSVersion     string   `json:"os_version,omitempty"`
	Version       string   `json:"version,omitempty"`
	Groups        []string `json:"groups"`
	LastKeepAlive string   `json:"last_keepalive,omitempty"`
	RegisteredAt  string   `json:"registered_at,omitempty"`
}

type Client struct {
	cfg   Config
	http  *http.Client
	token string
}

func New(cfg Config) (*Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.Insecure}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("ca_pem tidak valid")
		}
		tc.RootCAs = pool
	}
	return &Client{cfg: cfg, http: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, ResponseHeaderTimeout: 20 * time.Second,
			DialContext: netguard.DialContext(netguard.AllowLoopback())}, // URL dari user: alamat internal diblokir
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, basic bool, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	if basic {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Wazuh API tidak terjangkau: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return fmt.Errorf("Wazuh API menolak kredensial atau izin (status %d)", res.StatusCode)
	case res.StatusCode >= 300:
		return fmt.Errorf("Wazuh API status %d", res.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("respons Wazuh API tidak terbaca")
	}
	return nil
}

// Authenticate mengambil JWT (POST /security/user/authenticate, basic auth).
func (c *Client) Authenticate(ctx context.Context) error {
	var out struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := c.do(ctx, "POST", "/security/user/authenticate", true, &out); err != nil {
		return err
	}
	if out.Data.Token == "" {
		return errors.New("Wazuh API tidak mengembalikan token")
	}
	c.token = out.Data.Token
	return nil
}

type rawAgent struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	IP     string   `json:"ip"`
	Status string   `json:"status"`
	Group  []string `json:"group"`
	OS     struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"os"`
	Version       string `json:"version"`
	LastKeepAlive string `json:"lastKeepAlive"`
	DateAdd       string `json:"dateAdd"`
}

// Agents mengambil daftar agent, opsional hanya satu grup. Agent 000 (manager) tidak disertakan.
func (c *Client) Agents(ctx context.Context, group string) ([]Agent, error) {
	var all []Agent
	for offset := 0; offset < maxAgents; offset += pageSize {
		q := url.Values{"limit": {strconv.Itoa(pageSize)}, "offset": {strconv.Itoa(offset)}, "sort": {"+id"},
			"select": {"id,name,ip,status,group,os.name,os.version,version,lastKeepAlive,dateAdd"}}
		if group != "" {
			q.Set("group", group)
		}
		var out struct {
			Data struct {
				Items []rawAgent `json:"affected_items"`
				Total int        `json:"total_affected_items"`
			} `json:"data"`
		}
		if err := c.do(ctx, "GET", "/agents?"+q.Encode(), false, &out); err != nil {
			return nil, err
		}
		for _, a := range out.Data.Items {
			if a.ID == "000" {
				continue
			}
			all = append(all, Agent{ID: a.ID, Name: a.Name, IP: a.IP, Status: a.Status, OSName: a.OS.Name, OSVersion: a.OS.Version,
				Version: a.Version, Groups: a.Group, LastKeepAlive: timeOrEmpty(a.LastKeepAlive), RegisteredAt: timeOrEmpty(a.DateAdd)})
		}
		if len(out.Data.Items) < pageSize || offset+pageSize >= out.Data.Total {
			break
		}
	}
	return all, nil
}

// Wazuh memakai "9999-12-31T23:59:59Z" untuk agent yang belum pernah terhubung.
func timeOrEmpty(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Year() >= 9999 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
