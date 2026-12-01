package aigw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// OpenAI memakai Responses API (/v1/responses): model reasoning (gpt-5.x, o-series) menolak function
// tools di /v1/chat/completions. store=false supaya data log tenant tidak disimpan di OpenAI;
// item reasoning dikirim balik dalam bentuk terenkripsi (include reasoning.encrypted_content).

type responsesSession struct {
	c     Config
	instr string
	tools []map[string]any
	input []json.RawMessage // item riwayat, dikirim balik apa adanya
}

func rawJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func userItem(text string) json.RawMessage {
	return rawJSON(map[string]any{"role": "user", "content": text})
}

func newResponsesSession(c Config, system string, tools []Tool, history []Exchange, question string) (Session, error) {
	defs := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		params := map[string]any{"type": "object", "properties": t.Properties}
		if len(t.Required) > 0 {
			params["required"] = t.Required
		}
		defs = append(defs, map[string]any{"type": "function", "name": t.Name, "description": t.Description, "parameters": params})
	}
	s := &responsesSession{c: c, instr: system, tools: defs}
	for _, h := range history {
		s.input = append(s.input, userItem(h.Question), rawJSON(map[string]any{"role": "assistant", "content": h.Answer}))
	}
	s.input = append(s.input, userItem(question))
	return s, nil
}

func (s *responsesSession) Step(ctx context.Context) (Turn, error) {
	body := map[string]any{
		"model": s.c.Model, "instructions": s.instr, "input": s.input, "store": false,
		"include": []string{"reasoning.encrypted_content"},
	}
	if len(s.tools) > 0 {
		body["tools"] = s.tools
	}
	var out struct {
		Model             string            `json:"model"`
		Status            string            `json:"status"`
		Output            []json.RawMessage `json:"output"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Usage struct {
			InputTokens        int64 `json:"input_tokens"`
			OutputTokens       int64 `json:"output_tokens"`
			InputTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"input_tokens_details"`
		} `json:"usage"`
	}
	if err := openaiDo(ctx, s.c, http.MethodPost, "/responses", body, &out); err != nil {
		return Turn{}, err
	}
	t := Turn{Model: out.Model, Usage: Usage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens,
		CacheReadTokens: out.Usage.InputTokensDetails.CachedTokens}}
	var text []string
	refused := false
	for _, raw := range out.Output {
		// Semua item output (reasoning, message, function_call) masuk riwayat tanpa diubah.
		s.input = append(s.input, raw)
		var item struct {
			Type      string `json:"type"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type    string `json:"type"`
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
			} `json:"content"`
		}
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		switch item.Type {
		case "message":
			for _, c := range item.Content {
				switch c.Type {
				case "output_text":
					text = append(text, c.Text)
				case "refusal":
					refused = true
					text = append(text, c.Refusal)
				}
			}
		case "function_call":
			args := strings.TrimSpace(item.Arguments)
			if args == "" {
				args = "{}"
			}
			t.Calls = append(t.Calls, ToolCall{ID: item.CallID, Name: item.Name, Input: json.RawMessage(args)})
		}
	}
	t.Text = strings.TrimSpace(strings.Join(text, "\n\n"))
	switch {
	case len(t.Calls) > 0:
		t.Stop = "tools"
	case refused:
		t.Stop = "refusal"
	case out.Status == "incomplete" && out.IncompleteDetails != nil && out.IncompleteDetails.Reason == "content_filter":
		t.Stop = "refusal"
	case out.Status == "incomplete":
		t.Stop = "max_tokens"
	case out.Status != "" && out.Status != "completed":
		return Turn{}, fmt.Errorf("openai: status respons %q", out.Status)
	default:
		t.Stop = "end"
	}
	return t, nil
}

func (s *responsesSession) AddToolResults(results []ToolResult) {
	for _, r := range results {
		content := r.Content
		if r.IsError {
			content = "ERROR: " + content
		}
		s.input = append(s.input, rawJSON(map[string]any{"type": "function_call_output", "call_id": r.ID, "output": content}))
	}
}
