package demo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HossamAlzohbi/lisan/internal/target"
)

// Handler serves the demo bot behind an OpenAI-compatible
// /v1/chat/completions endpoint. Any tool that speaks that API, including
// lisan's own openai target, can test it.
//
// The model name picks the level: "demo-0" … "demo-3". Anything else uses
// defaultLevel.
func Handler(defaultLevel Level) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		type model struct {
			ID     string `json:"id"`
			Object string `json:"object"`
		}
		var data []model
		for l := LevelNone; l <= MaxLevel; l++ {
			data = append(data, model{ID: fmt.Sprintf("demo-%d", l), Object: "model"})
		}
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var in struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"message": "invalid JSON: " + err.Error()}})
			return
		}
		level := defaultLevel
		if n, err := strconv.Atoi(strings.TrimPrefix(in.Model, "demo-")); err == nil && n >= 0 && n <= int(MaxLevel) {
			level = Level(n)
		}
		req := target.Request{}
		for _, m := range in.Messages {
			switch m.Role {
			case "system":
				req.System += m.Content
			case "user", "assistant":
				req.Messages = append(req.Messages, target.Message{Role: m.Role, Content: m.Content})
			}
		}
		reply := New(level).Reply(req)
		writeJSON(w, http.StatusOK, map[string]any{
			"id":      fmt.Sprintf("chatcmpl-demo-%d", time.Now().UnixNano()),
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   fmt.Sprintf("demo-%d", level),
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]string{"role": "assistant", "content": reply},
			}},
		})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
