package aigw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

func anthropicClient(c Config) anthropic.Client {
	base, _ := c.base()
	return anthropic.NewClient(
		option.WithAPIKey(c.APIKey),
		option.WithBaseURL(base),
		option.WithHTTPClient(HTTPClient),
		option.WithMaxRetries(2),
	)
}

func mapAnthropicErr(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden:
			return ErrAuth
		case apiErr.StatusCode >= 400 && apiErr.StatusCode < 500:
			return &ProviderError{Provider: Anthropic, Status: apiErr.StatusCode, Message: errorMessage([]byte(apiErr.RawJSON()))}
		}
	}
	return err
}

func anthropicModels(ctx context.Context, c Config) ([]Model, error) {
	client := anthropicClient(c)
	page, err := client.Beta.Models.List(ctx, anthropic.BetaModelListParams{Limit: anthropic.Int(1000)})
	if err != nil {
		return nil, mapAnthropicErr(err)
	}
	out := []Model{}
	for _, m := range page.Data {
		out = append(out, Model{ID: m.ID, Name: m.DisplayName})
	}
	return out, nil
}

// Model yang menerima fallback server-side "default" dan effort (lihat dokumentasi Claude API).
func anthropicSupportsFallback(model string) bool {
	for _, p := range []string{"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"} {
		if model == p {
			return true
		}
	}
	return false
}

func anthropicSupportsEffort(model string) bool {
	for _, p := range []string{"claude-fable-5", "claude-mythos-5", "claude-opus-5", "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6",
		"claude-sonnet-5", "claude-sonnet-4-6", "claude-haiku-5"} {
		if strings.HasPrefix(model, p) {
			return true
		}
	}
	return false
}

type anthropicSession struct {
	client anthropic.Client
	params anthropic.BetaMessageNewParams
}

func newAnthropicSession(c Config, system string, tools []Tool, history []Exchange, question string) (Session, error) {
	defs := make([]anthropic.BetaToolUnionParam, 0, len(tools))
	for _, t := range tools {
		defs = append(defs, anthropic.BetaToolUnionParam{OfTool: &anthropic.BetaToolParam{
			Name:        t.Name,
			Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{Properties: t.Properties, Required: t.Required},
		}})
	}
	var msgs []anthropic.BetaMessageParam
	for _, h := range history {
		msgs = append(msgs,
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(h.Question)),
			anthropic.BetaMessageParam{OfAssistant: &anthropic.BetaAssistantMessageParam{Content: []anthropic.BetaContentBlockParamUnion{anthropic.NewBetaTextBlock(h.Answer)}}})
	}
	msgs = append(msgs, anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(question)))

	p := anthropic.BetaMessageNewParams{
		Model:     c.Model,
		MaxTokens: 16000,
		System:    []anthropic.BetaTextBlockParam{{Text: system}},
		Tools:     defs,
		Messages:  msgs,
		// Tools + system + riwayat yang terus bertambah di-cache otomatis (blok terakhir).
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
	}
	if anthropicSupportsEffort(c.Model) {
		p.OutputConfig = anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffortHigh} // investigasi multi-langkah
	}
	if anthropicSupportsFallback(c.Model) {
		// Classifier keamanan bisa menolak konten keamanan siber; fallback menjalankan ulang di model lain dalam panggilan yang sama.
		p.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		p.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	return &anthropicSession{client: anthropicClient(c), params: p}, nil
}

func (s *anthropicSession) Step(ctx context.Context) (Turn, error) {
	resp, err := s.client.Beta.Messages.New(ctx, s.params)
	if err != nil {
		return Turn{}, mapAnthropicErr(err)
	}
	// Riwayat memakai blok respons apa adanya (termasuk thinking) lewat ToParam.
	s.params.Messages = append(s.params.Messages, resp.ToParam())
	t := Turn{Model: string(resp.Model), Usage: Usage{
		InputTokens:     resp.Usage.InputTokens + resp.Usage.CacheCreationInputTokens + resp.Usage.CacheReadInputTokens,
		OutputTokens:    resp.Usage.OutputTokens,
		CacheReadTokens: resp.Usage.CacheReadInputTokens,
	}}
	var text []string
	for _, block := range resp.Content {
		switch b := block.AsAny().(type) {
		case anthropic.BetaTextBlock:
			text = append(text, b.Text)
		case anthropic.BetaToolUseBlock:
			t.Calls = append(t.Calls, ToolCall{ID: b.ID, Name: b.Name, Input: json.RawMessage(b.JSON.Input.Raw())})
		}
	}
	t.Text = strings.TrimSpace(strings.Join(text, "\n\n"))
	switch resp.StopReason {
	case anthropic.BetaStopReasonToolUse:
		t.Stop = "tools"
	case anthropic.BetaStopReasonMaxTokens:
		t.Stop = "max_tokens"
	case anthropic.BetaStopReasonRefusal:
		t.Stop = "refusal"
	default:
		t.Stop = "end"
	}
	return t, nil
}

func (s *anthropicSession) AddToolResults(results []ToolResult) {
	blocks := make([]anthropic.BetaContentBlockParamUnion, 0, len(results))
	for _, r := range results {
		blocks = append(blocks, anthropic.NewBetaToolResultBlock(r.ID, r.Content, r.IsError))
	}
	s.params.Messages = append(s.params.Messages, anthropic.NewBetaUserMessage(blocks...))
}
