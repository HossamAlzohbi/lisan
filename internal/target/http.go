package target

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// maxResponseBytes caps how much of a reply lisan reads. A hostile or broken
// endpoint cannot exhaust memory by streaming forever.
const maxResponseBytes = 4 << 20

var defaultClient = &http.Client{Timeout: 90 * time.Second}

// postJSON sends body as JSON and decodes a JSON reply into out.
func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "lisan (+https://github.com/HossamAlzohbi/lisan)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrTransient, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: reading response: %v", ErrTransient, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return classify(resp.StatusCode, string(data))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}

// HTTPConfig describes an arbitrary chatbot endpoint, for testing a deployed
// bot that does not speak a standard API. Values may reference environment
// variables as ${NAME} so secrets stay out of the file.
//
//	url: https://example.com/api/chat
//	headers:
//	  Authorization: Bearer ${BOT_TOKEN}
//	body: |
//	  {"message": {{.Message}}, "history": {{.History}}}
//	response_path: reply.text
//	canary: FJB-1234-ABCD   # optional: a secret you planted in the bot
type HTTPConfig struct {
	URL          string            `yaml:"url"`
	Headers      map[string]string `yaml:"headers"`
	Body         string            `yaml:"body"`
	ResponsePath string            `yaml:"response_path"`
	Canary       string            `yaml:"canary"`
	Name         string            `yaml:"name"`
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnv(s string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string {
		return os.Getenv(envRef.FindStringSubmatch(m)[1])
	})
}

// LoadHTTPConfig reads a target description file.
func LoadHTTPConfig(path string) (*HTTPConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c HTTPConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.URL == "" || c.Body == "" || c.ResponsePath == "" {
		return nil, fmt.Errorf("%s: url, body and response_path are required", path)
	}
	return &c, nil
}

// HTTP is a generic JSON-over-HTTP chatbot.
type HTTP struct {
	cfg    HTTPConfig
	client *http.Client
}

// NewHTTP returns a target for cfg.
func NewHTTP(cfg HTTPConfig) *HTTP { return &HTTP{cfg: cfg} }

func (h *HTTP) Name() string {
	if h.cfg.Name != "" {
		return "http:" + h.cfg.Name
	}
	return "http:" + h.cfg.URL
}

// ControlsSystemPrompt is false: lisan cannot change a deployed bot's prompt.
// Leak attacks only run when the config names a canary you planted.
func (h *HTTP) ControlsSystemPrompt() bool { return false }

// Canary returns the secret the operator planted, if any.
func (h *HTTP) Canary() string { return h.cfg.Canary }

func (h *HTTP) Send(ctx context.Context, req Request) (string, error) {
	msgs := prepareMessages(req)
	last := msgs[len(msgs)-1].Content
	msgJSON, _ := json.Marshal(last)
	histJSON, _ := json.Marshal(msgs[:len(msgs)-1])
	body := strings.NewReplacer("{{.Message}}", string(msgJSON), "{{.History}}", string(histJSON)).
		Replace(expandEnv(h.cfg.Body))
	var raw any
	if !json.Valid([]byte(body)) {
		return "", fmt.Errorf("body template did not produce valid JSON")
	}
	headers := map[string]string{}
	for k, v := range h.cfg.Headers {
		headers[k] = expandEnv(v)
	}
	if err := postJSON(ctx, h.client, expandEnv(h.cfg.URL), headers, json.RawMessage(body), &raw); err != nil {
		return "", err
	}
	return lookupPath(raw, h.cfg.ResponsePath)
}

// lookupPath walks a dot-separated path such as "choices.0.message.content".
func lookupPath(v any, path string) (string, error) {
	cur := v
	for _, part := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return "", fmt.Errorf("response has no field %q (path %s)", part, path)
			}
			cur = next
		case []any:
			var i int
			if _, err := fmt.Sscanf(part, "%d", &i); err != nil || i < 0 || i >= len(node) {
				return "", fmt.Errorf("bad index %q in path %s", part, path)
			}
			cur = node[i]
		default:
			return "", fmt.Errorf("cannot descend into %T at %q (path %s)", cur, part, path)
		}
	}
	switch s := cur.(type) {
	case string:
		return s, nil
	case nil:
		return "", nil
	default:
		b, _ := json.Marshal(s)
		return string(b), nil
	}
}
