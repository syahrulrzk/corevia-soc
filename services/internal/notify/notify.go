// Package notify mengirim alert ke channel notifikasi tenant: webhook (JSON, ditandatangani HMAC
// bila ada secret; juga memuat "text"/"content" agar langsung cocok untuk Slack, Mattermost, Discord)
// dan Telegram (Bot API). URL webhook diisi user, jadi koneksi ke alamat internal COREVIA diblokir.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"corevia/services/internal/netguard"
)

var (
	// TelegramBase bisa diganti di tes.
	TelegramBase = "https://api.telegram.org"
	HTTPClient   = &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{DialContext: netguard.DialContext(netguard.AllowLoopback()), TLSHandshakeTimeout: 10 * time.Second},
		// Redirect bisa diarahkan ke alamat internal; netguard tetap memblokir saat dial, tapi tidak perlu diikuti.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	telegramToken = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

type Alert struct {
	ID         string    `json:"id"`
	Tenant     string    `json:"tenant"`
	Rule       string    `json:"rule"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	Group      string    `json:"group,omitempty"`
	EventCount int       `json:"event_count"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	URL        string    `json:"url,omitempty"`
	Test       bool      `json:"test,omitempty"`
}

// CheckWebhook: http(s), tanpa kredensial di URL. Alamat internal ditolak saat dial.
func CheckWebhook(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || len(raw) > 500 {
		return "", errors.New("URL webhook tidak valid")
	}
	return raw, nil
}

func CheckTelegram(chatID, token string) error {
	if !telegramChat.MatchString(strings.TrimSpace(chatID)) {
		return errors.New("chat_id Telegram tidak valid")
	}
	if token != "" && !telegramToken.MatchString(token) {
		return errors.New("token bot Telegram tidak valid")
	}
	return nil
}

func text(a Alert) string {
	head := "🚨 COREVIA SOC"
	if a.Test {
		head = "✅ COREVIA SOC · uji notifikasi"
	}
	lines := []string{head, fmt.Sprintf("[%s] %s", strings.ToUpper(a.Severity), a.Title), "Tenant: " + a.Tenant, "Aturan: " + a.Rule}
	if a.Group != "" {
		lines = append(lines, "Grup: "+a.Group)
	}
	loc, _ := time.LoadLocation("Asia/Jakarta")
	lines = append(lines, fmt.Sprintf("Event: %d · %s – %s WIB", a.EventCount, a.FirstSeen.In(loc).Format("02 Jan 15:04"), a.LastSeen.In(loc).Format("15:04")))
	if a.URL != "" {
		lines = append(lines, a.URL)
	}
	return strings.Join(lines, "\n")
}

// cleanErr membuang URL dari error transport (URL Telegram memuat token bot).
func cleanErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("koneksi gagal: %v", ue.Err)
	}
	return err
}

// Send mengirim satu alert. secret: token bot (telegram) atau secret HMAC (webhook, boleh kosong).
func Send(ctx context.Context, kind, target string, secret []byte, a Alert) error {
	switch kind {
	case "webhook":
		return sendWebhook(ctx, target, secret, a)
	case "telegram":
		return sendTelegram(ctx, target, string(secret), a)
	}
	return fmt.Errorf("jenis channel tidak dikenal: %q", kind)
}

func sendWebhook(ctx context.Context, target string, secret []byte, a Alert) error {
	if _, err := CheckWebhook(target); err != nil {
		return err
	}
	msg := text(a)
	body, _ := json.Marshal(map[string]any{"event": "alert.created", "alert": a, "text": msg, "content": msg})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("URL webhook tidak valid")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "COREVIA-SOC")
	req.Header.Set("X-Corevia-Timestamp", ts)
	if len(secret) > 0 {
		// Penerima memverifikasi: HMAC-SHA256(secret, timestamp + "." + body).
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(ts + "."))
		m.Write(body)
		req.Header.Set("X-Corevia-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	res, err := HTTPClient.Do(req)
	if err != nil {
		return cleanErr(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook membalas status %d", res.StatusCode)
	}
	return nil
}

func sendTelegram(ctx context.Context, chatID, token string, a Alert) error {
	if err := CheckTelegram(chatID, token); err != nil || token == "" {
		if err == nil {
			err = errors.New("token bot Telegram kosong")
		}
		return err
	}
	msg := html.EscapeString(text(a))
	body, _ := json.Marshal(map[string]any{"chat_id": strings.TrimSpace(chatID), "text": msg, "parse_mode": "HTML", "disable_web_page_preview": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, TelegramBase+"/bot"+token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return errors.New("permintaan Telegram tidak valid")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := HTTPClient.Do(req)
	if err != nil {
		return cleanErr(err)
	}
	defer res.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out)
	if !out.OK {
		d := strings.ReplaceAll(out.Description, token, "***")
		if d == "" {
			d = fmt.Sprintf("status %d", res.StatusCode)
		}
		return fmt.Errorf("Telegram: %s", d)
	}
	return nil
}
