package aigw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeProvider: server palsu; handler menerima body request yang sudah di-decode.
func fakeProvider(t *testing.T, provider string, handle func(path string, body map[string]any, r *http.Request) (int, any)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		code, out := handle(r.URL.Path, body, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	old, oldClient := BaseURLs[provider], HTTPClient
	BaseURLs[provider] = srv.URL + map[string]string{Anthropic: "", OpenAI: "/v1", Gemini: "/v1beta/openai"}[provider]
	HTTPClient = srv.Client() // klien asli memblokir loopback (lihat TestBlocksInternal)
	t.Cleanup(func() { BaseURLs[provider], HTTPClient = old, oldClient })
}

var testTools = []Tool{{Name: "search_events", Description: "cari", Properties: map[string]any{"q": map[string]any{"type": "string"}}, Required: []string{"q"}}}

func TestAnthropicToolLoop(t *testing.T) {
	// Kredensial milik host tidak boleh dipakai untuk request tenant.
	t.Setenv("ANTHROPIC_API_KEY", "host-key")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "host-token")
	var calls []map[string]any
	fakeProvider(t, Anthropic, func(path string, body map[string]any, r *http.Request) (int, any) {
		if r.Header.Get("X-Api-Key") != "sk-test" && r.Header.Get("Authorization") != "Bearer sk-test" {
			return 401, map[string]any{"type": "error", "error": map[string]string{"type": "authentication_error", "message": "bad key"}}
		}
		if path == "/v1/models" {
			return 200, map[string]any{"data": []map[string]any{{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5", "type": "model", "created_at": "2026-01-01T00:00:00Z"},
				{"id": "claude-haiku-5-5", "display_name": "Claude Haiku 5.5", "type": "model", "created_at": "2026-01-01T00:00:00Z"}}, "has_more": false}
		}
		calls = append(calls, body)
		usage := map[string]any{"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 50, "cache_creation_input_tokens": 0}
		if len(calls) == 1 {
			return 200, map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": "tool_use", "usage": usage,
				"content": []map[string]any{
					{"type": "thinking", "thinking": "", "signature": "sig-abc"},
					{"type": "text", "text": "Saya cari dulu."},
					{"type": "tool_use", "id": "toolu_1", "name": "search_events", "input": map[string]any{"q": "ssh"}}}}
		}
		return 200, map[string]any{"id": "msg_2", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": "end_turn", "usage": usage,
			"content": []map[string]any{{"type": "text", "text": "Ada 3 login gagal."}}}
	})
	c := Config{Provider: Anthropic, APIKey: "sk-test", Model: "claude-opus-5-5"}

	models, err := ListModels(context.Background(), c)
	if err != nil || len(models) != 2 || Recommend(Anthropic, models) != "claude-opus-5-5" {
		t.Fatalf("ListModels = %v, %v", models, err)
	}
	if _, err := ListModels(context.Background(), Config{Provider: Anthropic, APIKey: "salah"}); !errors.Is(err, ErrAuth) {
		t.Errorf("key salah: %v, mau ErrAuth", err)
	}

	s, err := NewSession(c, "SYSTEM", testTools, []Exchange{{"tanya lama", "jawab lama"}}, "login gagal?")
	if err != nil {
		t.Fatal(err)
	}
	turn, err := s.Step(context.Background())
	if err != nil || turn.Stop != "tools" || len(turn.Calls) != 1 || string(turn.Calls[0].Input) != `{"q":"ssh"}` || turn.Usage.InputTokens != 150 {
		t.Fatalf("turn 1 = %+v, %v", turn, err)
	}
	s.AddToolResults([]ToolResult{{ID: "toolu_1", Content: `{"total":3}`}})
	turn, err = s.Step(context.Background())
	if err != nil || turn.Stop != "end" || turn.Text != "Ada 3 login gagal." {
		t.Fatalf("turn 2 = %+v, %v", turn, err)
	}

	first, second := calls[0], calls[1]
	if first["model"] != "claude-opus-5-5" || first["fallbacks"] != "default" || first["cache_control"] == nil ||
		first["output_config"].(map[string]any)["effort"] != "high" || len(first["messages"].([]any)) != 3 {
		t.Errorf("request 1: %v", first)
	}
	msgs := second["messages"].([]any)
	if len(msgs) != 5 {
		t.Fatalf("request 2: %d pesan, mau 5", len(msgs))
	}
	// Giliran asisten dikirim balik utuh (thinking + signature), lalu tool_result dalam satu pesan user.
	asst, _ := json.Marshal(msgs[3])
	res, _ := json.Marshal(msgs[4])
	if !strings.Contains(string(asst), `"signature":"sig-abc"`) || !strings.Contains(string(asst), `"tool_use"`) ||
		!strings.Contains(string(res), `"tool_result"`) || !strings.Contains(string(res), `"tool_use_id":"toolu_1"`) {
		t.Errorf("riwayat: asisten=%s hasil=%s", asst, res)
	}

	// Model lama: tanpa fallback/effort (parameter itu ditolak di model tersebut).
	calls = nil
	s, _ = NewSession(Config{Provider: Anthropic, APIKey: "sk-test", Model: "claude-haiku-4-5"}, "S", testTools, nil, "q")
	_, _ = s.Step(context.Background())
	if _, ok := calls[0]["fallbacks"]; ok {
		t.Errorf("fallbacks dikirim untuk claude-haiku-4-5")
	}
	if _, ok := calls[0]["output_config"]; ok {
		t.Errorf("effort dikirim untuk claude-haiku-4-5")
	}
}

func TestChatCompletionsToolLoop(t *testing.T) {
	var calls []map[string]any
	fakeProvider(t, Gemini, func(path string, body map[string]any, r *http.Request) (int, any) {
		if r.Header.Get("Authorization") != "Bearer sk-oa" {
			return 401, map[string]any{"error": map[string]string{"message": "bad key"}}
		}
		if path == "/v1beta/openai/models" {
			return 200, map[string]any{"data": []map[string]string{{"id": "models/gemini-2.5-pro"}, {"id": "models/text-embedding-004"}, {"id": "models/gemini-2.5-flash"}, {"id": "models/imagen-4.0"}}}
		}
		calls = append(calls, body)
		if len(calls) == 1 {
			return 200, map[string]any{"model": "gpt-5.5", "choices": []map[string]any{{"finish_reason": "tool_calls", "message": map[string]any{
				"role": "assistant", "content": nil, "tool_calls": []map[string]any{
					{"id": "call_a", "type": "function", "function": map[string]string{"name": "search_events", "arguments": `{"q":"ssh"}`}},
					{"id": "call_b", "type": "function", "function": map[string]string{"name": "search_events", "arguments": ``}}}}}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5}}
		}
		return 200, map[string]any{"model": "gpt-5.5", "choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Selesai."}}}}
	})
	c := Config{Provider: Gemini, APIKey: "sk-oa", Model: "gemini-2.5-pro"}
	models, err := ListModels(context.Background(), c)
	if err != nil || len(models) != 2 || Recommend(Gemini, models) != "gemini-2.5-pro" {
		t.Fatalf("ListModels = %v, %v", models, err)
	}
	s, _ := NewSession(c, "SYSTEM", testTools, nil, "q")
	turn, err := s.Step(context.Background())
	if err != nil || turn.Stop != "tools" || len(turn.Calls) != 2 || string(turn.Calls[1].Input) != "{}" {
		t.Fatalf("turn 1 = %+v, %v", turn, err)
	}
	s.AddToolResults([]ToolResult{{ID: "call_a", Content: "ok"}, {ID: "call_b", Content: "gagal", IsError: true}})
	if turn, err = s.Step(context.Background()); err != nil || turn.Stop != "end" || turn.Text != "Selesai." {
		t.Fatalf("turn 2 = %+v, %v", turn, err)
	}
	raw, _ := json.Marshal(calls[1]["messages"])
	if !strings.Contains(string(raw), `"role":"system"`) || !strings.Contains(string(raw), `"content":"ERROR: gagal","role":"tool","tool_call_id":"call_b"`) ||
		!strings.Contains(string(raw), `"tool_calls"`) || strings.Contains(string(raw), `"arguments":""`) {
		t.Errorf("riwayat OpenAI: %s", raw)
	}
	if calls[0]["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["parameters"].(map[string]any)["type"] != "object" {
		t.Errorf("definisi tool: %v", calls[0]["tools"])
	}
}

func TestOpenAIResponsesToolLoop(t *testing.T) {
	var calls []map[string]any
	fakeProvider(t, OpenAI, func(path string, body map[string]any, r *http.Request) (int, any) {
		if r.Header.Get("Authorization") != "Bearer sk-oa" {
			return 401, map[string]any{"error": map[string]string{"message": "bad key"}}
		}
		if path == "/v1/models" {
			return 200, map[string]any{"data": []map[string]string{{"id": "gpt-5.6-sol"}, {"id": "text-embedding-3-large"}, {"id": "gpt-4o"}, {"id": "whisper-1"}}}
		}
		if path != "/v1/responses" {
			return 404, map[string]any{"error": map[string]string{"message": "wrong path " + path}}
		}
		if body["model"] == "gpt-tanpa-tools" {
			// Bentuk error asli dari OpenAI untuk model yang tidak mendukung fitur.
			return 400, map[string]any{"error": map[string]any{"message": "Function tools with reasoning_effort are not supported for gpt-tanpa-tools.", "type": "invalid_request_error"}}
		}
		calls = append(calls, body)
		usage := map[string]any{"input_tokens": 40, "output_tokens": 8, "input_tokens_details": map[string]any{"cached_tokens": 30}}
		if len(calls) == 1 {
			return 200, map[string]any{"model": "gpt-5.6-sol", "status": "completed", "usage": usage, "output": []map[string]any{
				{"type": "reasoning", "id": "rs_1", "summary": []any{}, "encrypted_content": "ENC-REASONING-1"},
				{"type": "function_call", "id": "fc_1", "call_id": "call_a", "name": "search_events", "arguments": `{"q":"ssh"}`},
				{"type": "function_call", "id": "fc_2", "call_id": "call_b", "name": "search_events", "arguments": ""}}}
		}
		return 200, map[string]any{"model": "gpt-5.6-sol", "status": "completed", "usage": usage, "output": []map[string]any{
			{"type": "reasoning", "id": "rs_2", "summary": []any{}, "encrypted_content": "ENC-REASONING-2"},
			{"type": "message", "id": "msg_1", "role": "assistant", "content": []map[string]any{{"type": "output_text", "text": "Selesai."}}}}}
	})
	c := Config{Provider: OpenAI, APIKey: "sk-oa", Model: "gpt-5.6-sol"}
	models, err := ListModels(context.Background(), c)
	if err != nil || len(models) != 2 {
		t.Fatalf("ListModels = %v, %v", models, err)
	}
	s, _ := NewSession(c, "SYSTEM", testTools, []Exchange{{"lama", "jawab lama"}}, "q")
	turn, err := s.Step(context.Background())
	if err != nil || turn.Stop != "tools" || len(turn.Calls) != 2 || turn.Calls[0].ID != "call_a" || string(turn.Calls[1].Input) != "{}" || turn.Usage.CacheReadTokens != 30 {
		t.Fatalf("turn 1 = %+v, %v", turn, err)
	}
	s.AddToolResults([]ToolResult{{ID: "call_a", Content: "ok"}, {ID: "call_b", Content: "gagal", IsError: true}})
	if turn, err = s.Step(context.Background()); err != nil || turn.Stop != "end" || turn.Text != "Selesai." {
		t.Fatalf("turn 2 = %+v, %v", turn, err)
	}
	first := calls[0]
	tool := first["tools"].([]any)[0].(map[string]any)
	if first["store"] != false || first["instructions"] != "SYSTEM" || tool["name"] != "search_events" || tool["type"] != "function" ||
		fmt.Sprint(first["include"]) != "[reasoning.encrypted_content]" || len(first["input"].([]any)) != 3 {
		t.Errorf("request 1: %v", first)
	}
	raw, _ := json.Marshal(calls[1]["input"])
	for _, want := range []string{`"encrypted_content":"ENC-REASONING-1"`, `"call_id":"call_a"`, `"type":"function_call_output"`, `"output":"ERROR: gagal"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("riwayat Responses tidak memuat %s: %s", want, raw)
		}
	}

	// Error 4xx provider diteruskan sebagai ProviderError dengan pesan aslinya.
	s, _ = NewSession(Config{Provider: OpenAI, APIKey: "sk-oa", Model: "gpt-tanpa-tools"}, "S", testTools, nil, "q")
	_, err = s.Step(context.Background())
	var pe *ProviderError
	if !errors.As(err, &pe) || pe.Status != 400 || !strings.Contains(pe.Message, "Function tools") {
		t.Errorf("error provider: %v", err)
	}
}

func TestGeminiModels(t *testing.T) {
	fakeProvider(t, Gemini, func(path string, _ map[string]any, _ *http.Request) (int, any) {
		if path != "/v1beta/openai/models" {
			return 404, map[string]any{}
		}
		return 200, map[string]any{"data": []map[string]string{{"id": "models/gemini-2.5-flash"}, {"id": "models/gemini-2.5-pro"}, {"id": "models/text-embedding-004"}, {"id": "models/imagen-4.0-generate-001"}}}
	})
	models, err := ListModels(context.Background(), Config{Provider: Gemini, APIKey: "g"})
	if err != nil || len(models) != 2 || models[0].ID != "gemini-2.5-flash" || Recommend(Gemini, models) != "gemini-2.5-pro" {
		t.Fatalf("Gemini models = %v, %v", models, err)
	}
}

func TestBlocksInternal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":[]}`)) }))
	defer srv.Close()
	// Klien bawaan: base URL user yang menunjuk ke loopback (mis. OpenSearch/PostgreSQL lokal) ditolak saat dial.
	_, err := ListModels(context.Background(), Config{Provider: OpenAICompatible, BaseURL: srv.URL})
	if err == nil {
		t.Fatal("loopback tidak diblokir")
	}
	for _, bad := range []string{"ftp://x", "http://user:pw@x", "http://x/?a=1", "not a url", ""} {
		if _, err := CheckBaseURL(bad); err == nil {
			t.Errorf("CheckBaseURL(%q) diterima", bad)
		}
	}
	if u, err := CheckBaseURL(" http://10.0.0.5:11434/v1/ "); err != nil || u != "http://10.0.0.5:11434/v1" {
		t.Errorf("CheckBaseURL LAN = %q, %v", u, err)
	}
}
