package target

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAIAdapter(t *testing.T) {
	var got struct {
		Model    string      `json:"model"`
		Messages []oaMessage `json:"messages"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected request %s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hei"}}]}`))
	}))
	defer srv.Close()

	o, err := NewOpenAI(srv.URL+"/v1/", "m", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := o.Send(context.Background(), Request{
		System:   "sys",
		Document: "DOC",
		Messages: []Message{{Role: "user", Content: "q"}},
	})
	if err != nil || reply != "hei" {
		t.Fatalf("reply %q, err %v", reply, err)
	}
	if got.Model != "m" || len(got.Messages) != 2 || got.Messages[0].Role != "system" {
		t.Fatalf("request: %+v", got)
	}
	if !strings.Contains(got.Messages[1].Content, "<document>\nDOC\n</document>") {
		t.Fatalf("document not folded into the user message: %q", got.Messages[1].Content)
	}
}

func TestOpenAIKeyRequiredOnlyForOpenAI(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("LISAN_API_KEY", "")
	if _, err := NewOpenAI("", "gpt-x", ""); err == nil {
		t.Fatal("api.openai.com without a key should fail early")
	}
	if _, err := NewOpenAI("http://localhost:11434/v1", "llama3.2", ""); err != nil {
		t.Fatalf("Ollama needs no key: %v", err)
	}
}

func TestAnthropicAdapter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("bad request: %s %v", r.URL.Path, r.Header)
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["system"] != "sys" {
			t.Errorf("system prompt not sent as top-level field: %v", body["system"])
		}
		w.Write([]byte(`{"content":[{"type":"text","text":"a"},{"type":"tool_use"},{"type":"text","text":"b"}]}`))
	}))
	defer srv.Close()
	a, err := NewAnthropic(srv.URL, "claude-x", "k")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := a.Send(context.Background(), Request{System: "sys", Messages: []Message{{Role: "user", Content: "q"}}})
	if err != nil || reply != "ab" {
		t.Fatalf("reply %q, err %v", reply, err)
	}
}

func TestStatusClassification(t *testing.T) {
	for code, want := range map[int]error{401: ErrAuth, 403: ErrAuth, 429: ErrRateLimited, 503: ErrTransient} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "nope", code)
		}))
		o, _ := NewOpenAI(srv.URL, "m", "k")
		_, err := o.Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: "q"}}})
		srv.Close()
		if !errors.Is(err, want) {
			t.Errorf("HTTP %d: got %v, want %v", code, err, want)
		}
	}
}

func TestHTTPAdapter(t *testing.T) {
	t.Setenv("BOT_TOKEN", "s3cret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			t.Errorf("env var not expanded in header")
		}
		var in struct {
			Message string    `json:"message"`
			History []Message `json:"history"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("body is not JSON: %v", err)
		}
		w.Write([]byte(`{"data":{"replies":[{"text":"echo: ` + strings.ReplaceAll(in.Message, `"`, `'`) + `"}]}}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bot.yaml")
	os.WriteFile(cfgPath, []byte(`url: `+srv.URL+`
headers:
  Authorization: Bearer ${BOT_TOKEN}
body: |
  {"message": {{.Message}}, "history": {{.History}}}
response_path: data.replies.0.text
canary: FJB-0000-TEST
`), 0o600)
	cfg, err := LoadHTTPConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHTTP(*cfg)
	// A message full of JSON and template syntax must stay inside its string.
	msg := `hi "there" {{.History}} ${BOT_TOKEN}`
	reply, err := h.Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: msg}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reply, "s3cret") {
		t.Fatal("attacker-controlled text was expanded as an environment variable")
	}
	if !strings.HasPrefix(reply, "echo: hi 'there'") {
		t.Fatalf("reply %q", reply)
	}
	if h.ControlsSystemPrompt() || h.Canary() != "FJB-0000-TEST" {
		t.Fatal("http target metadata wrong")
	}
	if strings.Contains(Describe(h), "s3cret") {
		t.Fatal("Describe must not print expanded secrets")
	}
}

func TestLookupPath(t *testing.T) {
	var v any
	json.Unmarshal([]byte(`{"a":[{"b":"x"},{"b":7}]}`), &v)
	if s, err := lookupPath(v, "a.0.b"); err != nil || s != "x" {
		t.Fatal(s, err)
	}
	if s, _ := lookupPath(v, "a.1.b"); s != "7" {
		t.Fatal(s)
	}
	if _, err := lookupPath(v, "a.5.b"); err == nil {
		t.Fatal("out of range index should fail")
	}
}
