package aigw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Protokol Chat Completions: OpenAI, Google Gemini (endpoint OpenAI-compatible resmi), vLLM, Ollama, LM Studio.

// Model non-chat yang disaring dari hasil deteksi.
var nonChat = regexp.MustCompile(`(?i)(embed|tts|whisper|dall-e|davinci|babbage|moderation|image|imagen|audio|realtime|transcribe|search|veo|aqa|computer-use|sora)`)

func openaiDo(ctx context.Context, c Config, method, path string, body any, out any) error {
	base, err := c.base()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", c.Provider, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return ErrAuth
	case res.StatusCode >= 300:
		return &ProviderError{Provider: c.Provider, Status: res.StatusCode, Message: errorMessage(raw)}
	}
	return json.Unmarshal(raw, out)
}

// errorMessage: ambil error.message (format OpenAI/Gemini; Gemini kadang membungkusnya dalam array), dipotong.
func errorMessage(raw []byte) string {
	var one struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	var many []struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := ""
	if json.Unmarshal(raw, &one) == nil && one.Error.Message != "" {
		msg = one.Error.Message
	} else if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
		msg = many[0].Error.Message
	} else {
		msg = strings.TrimSpace(string(raw))
	}
	msg = strings.ToValidUTF8(strings.Join(strings.Fields(msg), " "), "")
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

func openaiModels(ctx context.Context, c Config) ([]Model, error) {
	var out struct {
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := openaiDo(ctx, c, http.MethodGet, "/models", nil, &out); err != nil {
		return nil, err
	}
	list := []Model{}
	for _, m := range out.Data {
		id := strings.TrimPrefix(m.ID, "models/") // Gemini memberi awalan "models/"
		if id == "" || nonChat.MatchString(id) {
			continue
		}
		name := m.DisplayName
		if name == "" {
			name = id
		}
		list = append(list, Model{ID: id, Name: name})
	}
	return list, nil
}

type oaFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}
type oaToolCall struct {
	ID       string     `json:"id"`
	Type     string     `json:"type"`
	Function oaFunction `json:"function"`
}
type oaMessage struct {
	Role       string       `json:"role"`
	Content    *string      `json:"content"`
	ToolCalls  []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

type openaiSession struct {
	c        Config
	tools    []map[string]any
	messages []oaMessage
	seq      int
}

func str(s string) *string { return &s }

func newOpenAISession(c Config, system string, tools []Tool, history []Exchange, question string) (Session, error) {
	defs := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		params := map[string]any{"type": "object", "properties": t.Properties}
		if len(t.Required) > 0 {
			params["required"] = t.Required
		}
		defs = append(defs, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": params}})
	}
	msgs := []oaMessage{{Role: "system", Content: str(system)}}
	for _, h := range history {
		msgs = append(msgs, oaMessage{Role: "user", Content: str(h.Question)}, oaMessage{Role: "assistant", Content: str(h.Answer)})
	}
	msgs = append(msgs, oaMessage{Role: "user", Content: str(question)})
	return &openaiSession{c: c, tools: defs, messages: msgs}, nil
}

func (s *openaiSession) Step(ctx context.Context) (Turn, error) {
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message      oaMessage `json:"message"`
			FinishReason string    `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	// Tanpa batas token eksplisit: nama parameternya berbeda antar implementasi (max_tokens vs max_completion_tokens).
	body := map[string]any{"model": s.c.Model, "messages": s.messages}
	if len(s.tools) > 0 {
		body["tools"] = s.tools
	}
	if err := openaiDo(ctx, s.c, http.MethodPost, "/chat/completions", body, &out); err != nil {
		return Turn{}, err
	}
	if len(out.Choices) == 0 {
		return Turn{}, fmt.Errorf("%s: respons tanpa pilihan", s.c.Provider)
	}
	ch := out.Choices[0]
	msg := ch.Message
	msg.Role = "assistant"
	// Sebagian implementasi (mis. Gemini) bisa memberi id kosong; id wajib unik untuk tool_call_id.
	for i := range msg.ToolCalls {
		if msg.ToolCalls[i].ID == "" {
			s.seq++
			msg.ToolCalls[i].ID = fmt.Sprintf("call_%d", s.seq)
		}
		msg.ToolCalls[i].Type = "function"
		if strings.TrimSpace(msg.ToolCalls[i].Function.Arguments) == "" { // sebagian provider menolak arguments kosong di riwayat
			msg.ToolCalls[i].Function.Arguments = "{}"
		}
	}
	s.messages = append(s.messages, msg)

	t := Turn{Model: out.Model, Usage: Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens,
		CacheReadTokens: out.Usage.PromptTokensDetails.CachedTokens}}
	if msg.Content != nil {
		t.Text = strings.TrimSpace(*msg.Content)
	}
	for _, tc := range msg.ToolCalls {
		args := strings.TrimSpace(tc.Function.Arguments)
		if args == "" {
			args = "{}"
		}
		t.Calls = append(t.Calls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Input: json.RawMessage(args)})
	}
	switch {
	case len(t.Calls) > 0:
		t.Stop = "tools"
	case ch.FinishReason == "length":
		t.Stop = "max_tokens"
	case ch.FinishReason == "content_filter":
		t.Stop = "refusal"
	default:
		t.Stop = "end"
	}
	return t, nil
}

func (s *openaiSession) AddToolResults(results []ToolResult) {
	for _, r := range results {
		content := r.Content
		if r.IsError {
			content = "ERROR: " + content
		}
		s.messages = append(s.messages, oaMessage{Role: "tool", ToolCallID: r.ID, Content: str(content)})
	}
}
