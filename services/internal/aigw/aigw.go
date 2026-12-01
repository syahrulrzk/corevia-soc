// Package aigw adalah AI model gateway COREVIA: satu antarmuka untuk beberapa provider
// (Anthropic Claude lewat SDK resmi; OpenAI, Google Gemini, dan server OpenAI-compatible lewat
// protokol Chat Completions). Konfigurasi (provider, API key, model) milik tiap tenant.
//
// Gateway tidak tahu apa pun tentang tenant atau data: tool dieksekusi pemanggil (core-api),
// yang menegakkan otorisasi. Riwayat percakapan disimpan dalam format asli provider supaya
// blok yang wajib dikirim balik apa adanya (mis. thinking Claude) tidak rusak.
package aigw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"corevia/services/internal/netguard"
)

const (
	Anthropic        = "anthropic"
	OpenAI           = "openai"
	Gemini           = "gemini"
	OpenAICompatible = "openai_compatible" // vLLM, Ollama, LM Studio, gateway internal
)

// BaseURLs bawaan per provider (bisa diganti di tes). openai_compatible wajib mengisi BaseURL sendiri.
var BaseURLs = map[string]string{
	Anthropic: "https://api.anthropic.com",
	OpenAI:    "https://api.openai.com/v1",
	Gemini:    "https://generativelanguage.googleapis.com/v1beta/openai",
}

var Providers = []string{Anthropic, OpenAI, Gemini, OpenAICompatible}

func ValidProvider(p string) bool {
	for _, x := range Providers {
		if p == x {
			return true
		}
	}
	return false
}

type Config struct {
	Provider string
	APIKey   string
	BaseURL  string // hanya untuk openai_compatible
	Model    string
}

func (c Config) base() (string, error) {
	if c.Provider == OpenAICompatible {
		if c.BaseURL == "" {
			return "", errors.New("base URL wajib untuk openai_compatible")
		}
		return strings.TrimSuffix(c.BaseURL, "/"), nil
	}
	b, ok := BaseURLs[c.Provider]
	if !ok {
		return "", fmt.Errorf("provider tidak dikenal: %q", c.Provider)
	}
	return b, nil
}

// CheckBaseURL memvalidasi URL server OpenAI-compatible yang diisi user (alamat internal diblokir lagi saat dial).
func CheckBaseURL(raw string) (string, error) {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 300 {
		return "", errors.New("base URL tidak valid")
	}
	return raw, nil
}

// HTTPClient untuk semua panggilan provider. Dial ke loopback/link-local/CIDR terlarang ditolak,
// karena base URL openai_compatible diisi user (SSRF).
var HTTPClient = &http.Client{
	Timeout: 180 * time.Second,
	Transport: &http.Transport{
		DialContext:           netguard.DialContext(netguard.AllowLoopback()),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 170 * time.Second,
		MaxIdleConnsPerHost:   4,
	},
}

// ErrAuth: API key ditolak provider (401/403). Pesan aman ditampilkan ke user.
var ErrAuth = errors.New("API key ditolak provider")

// ProviderError: provider menolak request (mis. 400 model tidak mendukung fitur, 404 model tidak ada).
// Message adalah pesan error dari provider (dipotong), aman untuk ditampilkan ke admin tenant.
type ProviderError struct {
	Provider string
	Status   int
	Message  string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("%s: status %d: %s", e.Provider, e.Status, e.Message)
}

type Model struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ListModels mendeteksi model yang bisa dipakai API key ini (hanya model chat/teks).
func ListModels(ctx context.Context, c Config) ([]Model, error) {
	var (
		list []Model
		err  error
	)
	switch c.Provider {
	case Anthropic:
		list, err = anthropicModels(ctx, c)
	case OpenAI, Gemini, OpenAICompatible:
		list, err = openaiModels(ctx, c)
	default:
		return nil, fmt.Errorf("provider tidak dikenal: %q", c.Provider)
	}
	if err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list, nil
}

// Recommend memilih model bawaan dari hasil deteksi: model terkuat yang dikenal, selain itu yang pertama.
func Recommend(provider string, models []Model) string {
	if len(models) == 0 {
		return ""
	}
	has := map[string]bool{}
	for _, m := range models {
		has[m.ID] = true
	}
	prefs := map[string][]string{
		Anthropic: {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-opus-4-8"},
		OpenAI:    {"gpt-5.5", "gpt-5.2", "gpt-5.1", "gpt-5", "gpt-4.1", "gpt-4o"},
		Gemini:    {"gemini-3-pro", "gemini-2.5-pro", "gemini-2.5-flash"},
	}[provider]
	for _, p := range prefs {
		if has[p] {
			return p
		}
	}
	// Tanpa preferensi yang cocok: nama yang mengandung "pro"/"opus" dulu, lalu yang pertama.
	for _, hint := range []string{"opus", "-pro"} {
		for _, m := range models {
			if strings.Contains(m.ID, hint) {
				return m.ID
			}
		}
	}
	return models[0].ID
}

// ---------- Percakapan dengan tool ----------

type Tool struct {
	Name        string
	Description string
	Properties  map[string]any
	Required    []string
}

type ToolCall struct {
	ID    string
	Name  string
	Input json.RawMessage
}

type ToolResult struct {
	ID      string
	Content string
	IsError bool
}

type Usage struct {
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens,omitempty"`
}

func (u *Usage) Add(o Usage) {
	u.InputTokens += o.InputTokens
	u.OutputTokens += o.OutputTokens
	u.CacheReadTokens += o.CacheReadTokens
}

type Turn struct {
	Text  string
	Calls []ToolCall
	// Stop: "end" (selesai), "tools" (minta tool), "max_tokens", "refusal".
	Stop  string
	Usage Usage
	Model string // model yang benar-benar menjawab (bisa model fallback)
}

// Exchange: tanya-jawab sebelumnya dalam percakapan (teks saja) untuk pertanyaan lanjutan.
type Exchange struct{ Question, Answer string }

type Session interface {
	// Step mengirim riwayat saat ini dan mencatat jawaban asisten ke riwayat.
	Step(ctx context.Context) (Turn, error)
	// AddToolResults menambahkan hasil semua tool dari Step terakhir dalam satu giliran.
	AddToolResults(results []ToolResult)
}

func NewSession(c Config, system string, tools []Tool, history []Exchange, question string) (Session, error) {
	if c.APIKey == "" && c.Provider != OpenAICompatible {
		return nil, errors.New("API key kosong")
	}
	if c.Model == "" {
		return nil, errors.New("model belum dipilih")
	}
	switch c.Provider {
	case Anthropic:
		return newAnthropicSession(c, system, tools, history, question)
	case OpenAI:
		return newResponsesSession(c, system, tools, history, question)
	case Gemini, OpenAICompatible:
		return newOpenAISession(c, system, tools, history, question)
	}
	return nil, fmt.Errorf("provider tidak dikenal: %q", c.Provider)
}
