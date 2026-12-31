package clients

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPOllamaClient_ChatStructured_PayloadAndSuccess(t *testing.T) {
	var seenRawBody string
	var seenMap map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var raw json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		seenRawBody = string(raw)
		if err := json.Unmarshal(raw, &seenMap); err != nil {
			t.Fatalf("unmarshal body map: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"q\":\"cobalt\"}"}}`))
	}))
	defer server.Close()

	client, err := NewHTTPOllamaClient(server.URL, "qwen3.5:4b", 5*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}

	schema := json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}`)
	out, err := client.ChatStructured(context.Background(), "sys prompt", "user prompt", schema)
	if err != nil {
		t.Fatalf("ChatStructured failed: %v", err)
	}
	if out != `{"q":"cobalt"}` {
		t.Fatalf("unexpected output: %q", out)
	}
	if !strings.Contains(seenRawBody, `"think":false`) {
		t.Fatalf("expected explicit \"think\":false in payload, got %s", seenRawBody)
	}
	if !strings.Contains(seenRawBody, `"stream":false`) {
		t.Fatalf("expected explicit \"stream\":false in payload, got %s", seenRawBody)
	}
	if _, hasTools := seenMap["tools"]; hasTools {
		t.Fatalf("tools must not be sent to Ollama: %s", seenRawBody)
	}
	if seenMap["keep_alive"] != "10m" {
		t.Fatalf("expected keep_alive=10m, got %v", seenMap["keep_alive"])
	}
	opts, _ := seenMap["options"].(map[string]any)
	if opts == nil || opts["num_ctx"] != float64(4096) {
		t.Fatalf("expected options.num_ctx=4096, got %v", opts)
	}
}

func TestHTTPOllamaClient_OfflineTimeoutCancelAndRedirects(t *testing.T) {
	// Ollama off -> ErrOllamaUnavailable
	closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedServer.URL
	closedServer.Close()

	offlineClient, err := NewHTTPOllamaClient(closedURL, "qwen3.5:4b", time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	if _, err := offlineClient.ChatStructured(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaUnavailable) {
		t.Fatalf("expected ErrOllamaUnavailable when Ollama is off, got %v", err)
	}

	// Timeout -> ErrOllamaTimeout
	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slowServer.Close()

	slowClient, err := NewHTTPOllamaClient(slowServer.URL, "qwen3.5:4b", 40*time.Millisecond, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	if _, err := slowClient.ChatStructured(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaTimeout) {
		t.Fatalf("expected ErrOllamaTimeout, got %v", err)
	}

	// Context cancellation -> context.Canceled
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(25*time.Millisecond, cancel)
	cancelClient, err := NewHTTPOllamaClient(slowServer.URL, "qwen3.5:4b", 2*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	if _, err := cancelClient.ChatStructured(ctx, "sys", "usr", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Malformed JSON -> ErrOllamaBadResponse
	badJSONServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	}))
	defer badJSONServer.Close()
	badClient, err := NewHTTPOllamaClient(badJSONServer.URL, "qwen3.5:4b", time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	if _, err := badClient.ChatStructured(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaBadResponse) {
		t.Fatalf("expected ErrOllamaBadResponse, got %v", err)
	}
}

func TestHTTPOllamaClient_NumPredictBudget(t *testing.T) {
	var seenOpts map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenOpts, _ = body["options"].(map[string]any)
		_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"ok\":true}"}}`))
	}))
	defer server.Close()

	client, err := NewHTTPOllamaClient(server.URL, "qwen3.5:4b", 5*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	client.SetNumPredict(512)

	if _, err := client.ChatStructuredWithBudget(context.Background(), "sys", "usr", nil, 160); err != nil {
		t.Fatalf("ChatStructuredWithBudget failed: %v", err)
	}
	if seenOpts["num_predict"] != float64(160) {
		t.Fatalf("expected options.num_predict=160, got %v", seenOpts["num_predict"])
	}

	if _, err := client.ChatStructuredWithBudget(context.Background(), "sys", "usr", nil, 999); err != nil {
		t.Fatalf("ChatStructuredWithBudget failed: %v", err)
	}
	if seenOpts["num_predict"] != float64(512) {
		t.Fatalf("expected options.num_predict capped at client default 512, got %v", seenOpts["num_predict"])
	}
}
