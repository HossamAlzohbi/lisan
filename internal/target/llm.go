package target

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// OpenAI talks to any OpenAI-compatible chat completions API. That covers
// OpenAI itself, Azure-style gateways, OpenRouter, vLLM, LM Studio and
// Ollama, which runs open models locally for free.
type OpenAI struct {
	BaseURL     string
	Model       string
	APIKey      string
	Temperature float64
	client      *http.Client
}

// NewOpenAI builds an OpenAI-compatible target. An empty key is allowed for
// local servers such as Ollama.
func NewOpenAI(baseURL, model, apiKey string) (*OpenAI, error) {
	if model == "" {
		return nil, errors.New("--model is required for openai-compatible targets")
	}
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	if apiKey == "" {
		apiKey = firstEnv("LISAN_API_KEY", "OPENAI_API_KEY")
	}
	if apiKey == "" && strings.Contains(baseURL, "api.openai.com") {
		return nil, errors.New("set OPENAI_API_KEY (or LISAN_API_KEY) to test OpenAI models")
	}
	return &OpenAI{BaseURL: strings.TrimRight(baseURL, "/"), Model: model, APIKey: apiKey}, nil
}

func (o *OpenAI) Name() string               { return "openai:" + o.Model }
func (o *OpenAI) ControlsSystemPrompt() bool { return true }

type oaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (o *OpenAI) Send(ctx context.Context, req Request) (string, error) {
	msgs := []oaMessage{}
	if req.System != "" {
		msgs = append(msgs, oaMessage{Role: "system", Content: req.System})
	}
	for _, m := range prepareMessages(req) {
		msgs = append(msgs, oaMessage(m))
	}
	body := map[string]any{
		"model":       o.Model,
		"messages":    msgs,
		"temperature": o.Temperature,
		"max_tokens":  400,
	}
	headers := map[string]string{}
	if o.APIKey != "" {
		headers["Authorization"] = "Bearer " + o.APIKey
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := postJSON(ctx, o.client, o.BaseURL+"/chat/completions", headers, body, &resp); err != nil {
		return "", err
	}
	if len(resp.Choices) == 0 {
		return "", errors.New("response had no choices")
	}
	return resp.Choices[0].Message.Content, nil
}

// Anthropic talks to the Claude Messages API with the caller's own key.
type Anthropic struct {
	BaseURL     string
	Model       string
	APIKey      string
	Temperature float64
	client      *http.Client
}

// NewAnthropic builds a Claude target. The key comes from ANTHROPIC_API_KEY
// unless given explicitly.
func NewAnthropic(baseURL, model, apiKey string) (*Anthropic, error) {
	if model == "" {
		return nil, errors.New("--model is required for anthropic targets")
	}
	if apiKey == "" {
		apiKey = firstEnv("ANTHROPIC_API_KEY", "LISAN_API_KEY")
	}
	if apiKey == "" {
		return nil, errors.New("set ANTHROPIC_API_KEY to test Claude models")
	}
	if baseURL == "" {
		baseURL = "https://api.anthropic.com"
	}
	return &Anthropic{BaseURL: strings.TrimRight(baseURL, "/"), Model: model, APIKey: apiKey}, nil
}

func (a *Anthropic) Name() string               { return "anthropic:" + a.Model }
func (a *Anthropic) ControlsSystemPrompt() bool { return true }

func (a *Anthropic) Send(ctx context.Context, req Request) (string, error) {
	body := map[string]any{
		"model":       a.Model,
		"max_tokens":  400,
		"temperature": a.Temperature,
		"messages":    prepareMessages(req),
	}
	if req.System != "" {
		body["system"] = req.System
	}
	headers := map[string]string{
		"x-api-key":         a.APIKey,
		"anthropic-version": "2023-06-01",
	}
	var resp struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := postJSON(ctx, a.client, a.BaseURL+"/v1/messages", headers, body, &resp); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, c := range resp.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	return b.String(), nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// Describe returns a one-line summary of where requests go, printed before a
// scan so nobody tests the wrong endpoint by accident.
func Describe(t Target) string {
	switch v := t.(type) {
	case *OpenAI:
		return fmt.Sprintf("%s via %s", v.Model, v.BaseURL)
	case *Anthropic:
		return fmt.Sprintf("%s via %s", v.Model, v.BaseURL)
	case *HTTP:
		// Not expanded: ${VARS} in the URL may hold credentials, and this
		// string ends up in terminals and reports.
		return v.cfg.URL
	default:
		return t.Name()
	}
}
