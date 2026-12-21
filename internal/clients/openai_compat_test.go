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

func TestHTTPOpenAICompatClient_Success(t *testing.T) {
	const testKey = "nvapi_test_secret_12345"
	var seenAuth string
	var seenBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/chat/completions" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		seenAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&seenBody); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-1",
			"model":"moonshotai/kimi-k2-instruct",
			"choices":[{"message":{"role":"assistant","content":"{\"answer\":\"Verified [1]\",\"cited_sources\":[1],\"caveats\":[]}"}}]
		}`))
	}))
	defer srv.Close()

	client, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider:  "nvidia",
		BaseURL:   srv.URL + "/",
		APIKey:    testKey,
		Model:     "moonshotai/kimi-k2-instruct",
		Timeout:   5 * time.Second,
		MaxTokens: 900,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}

	schema := json.RawMessage(`{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"]}`)
	out, err := client.ChatStructured(context.Background(), "system instructions", "user question", schema)
	if err != nil {
		t.Fatalf("ChatStructured failed: %v", err)
	}
	if !strings.Contains(out, `"Verified [1]"`) {
		t.Fatalf("unexpected completion output: %q", out)
	}
	if seenAuth != "Bearer "+testKey {
		t.Fatalf("expected Bearer auth header, got %q", seenAuth)
	}
	if seenBody["model"] != "moonshotai/kimi-k2-instruct" {
		t.Fatalf("expected model moonshotai/kimi-k2-instruct, got %v", seenBody["model"])
	}
	if seenBody["max_tokens"] != float64(900) {
		t.Fatalf("expected max_tokens=900, got %v", seenBody["max_tokens"])
	}
	if _, hasTools := seenBody["tools"]; hasTools {
		t.Fatalf("tools must not be sent to cloud provider")
	}
}

func TestHTTPOpenAICompatClient_MissingKey(t *testing.T) {
	if _, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  "https://integrate.api.nvidia.com/v1",
		APIKey:   "   ",
		Model:    "moonshotai/kimi-k2-instruct",
	}); err == nil {
		t.Fatal("expected error when API key is missing")
	}

	uninit := &HTTPOpenAICompatClient{provider: "nvidia", baseURL: "http://127.0.0.1:9", model: "m"}
	if _, err := uninit.ChatStructured(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaUnavailable) {
		t.Fatalf("expected ErrOllamaUnavailable when key is absent on call, got %v", err)
	}
}

func TestHTTPOpenAICompatClient_TimeoutAndMalformedAndRedirect(t *testing.T) {
	const testKey = "sk_secret_never_leak_999"

	// 1. Timeout
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	slowClient, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  slowSrv.URL,
		APIKey:   testKey,
		Model:    "moonshotai/kimi-k2-instruct",
		Timeout:  35 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient slow: %v", err)
	}
	if _, err := slowClient.ChatStructured(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaTimeout) {
		t.Fatalf("expected ErrOllamaTimeout on slow server, got %v", err)
	}

	// 2. Malformed JSON, empty choices, and 401 error redaction
	for name, handler := range map[string]http.HandlerFunc{
		"invalid-json": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`not json`))
		},
		"empty-choices": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"1","choices":[]}`))
		},
		"empty-content": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"content":"   "}}]}`))
		},
		"unauthorized": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid key ` + testKey + `"}}`))
		},
		"redirect-blocked": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example/steal", http.StatusFound)
		},
	} {
		srv := httptest.NewServer(handler)
		client, cErr := NewHTTPOpenAICompatClient(OpenAICompatConfig{
			Provider: "nvidia",
			BaseURL:  srv.URL,
			APIKey:   testKey,
			Model:    "moonshotai/kimi-k2-instruct",
			Timeout:  time.Second,
		})
		if cErr != nil {
			srv.Close()
			t.Fatalf("%s constructor: %v", name, cErr)
		}
		_, callErr := client.ChatStructured(context.Background(), "sys", "usr", nil)
		srv.Close()
		if !errors.Is(callErr, ErrOllamaBadResponse) {
			t.Fatalf("%s: expected ErrOllamaBadResponse, got %v", name, callErr)
		}
		if strings.Contains(callErr.Error(), testKey) {
			t.Fatalf("%s: error must never leak API key: %v", name, callErr)
		}
	}
}


func TestHTTPOpenAICompatClient_ChatStructuredWithMeta_TokenUsage(t *testing.T) {
	// With usage object present
	srvWithUsage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-u1",
			"model":"moonshotai/kimi-k2-instruct",
			"choices":[{"message":{"role":"assistant","content":"{\"intent\":\"lookup\"}"}}],
			"usage":{"prompt_tokens":140,"completion_tokens":28,"total_tokens":168}
		}`))
	}))
	defer srvWithUsage.Close()

	client, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  srvWithUsage.URL,
		APIKey:   "nvapi_usage_test",
		Model:    "moonshotai/kimi-k2-instruct",
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}

	res, err := client.ChatStructuredWithMeta(context.Background(), "sys", "usr", json.RawMessage(`{"type":"object"}`))
	if err != nil {
		t.Fatalf("ChatStructuredWithMeta failed: %v", err)
	}
	if !res.Usage.Available || res.Usage.PromptTokens != 140 || res.Usage.CompletionTokens != 28 || res.Usage.TotalTokens != 168 {
		t.Fatalf("unexpected decoded token usage: %+v", res.Usage)
	}

	// Without usage object present
	srvNoUsage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-u2",
			"choices":[{"message":{"role":"assistant","content":"{\"intent\":\"lookup\"}"}}]
		}`))
	}))
	defer srvNoUsage.Close()

	client2, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  srvNoUsage.URL,
		APIKey:   "nvapi_usage_test2",
		Model:    "moonshotai/kimi-k2-instruct",
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient(2) failed: %v", err)
	}

	res2, err := client2.ChatStructuredWithMeta(context.Background(), "sys", "usr", nil)
	if err != nil {
		t.Fatalf("ChatStructuredWithMeta(2) failed: %v", err)
	}
	if res2.Usage.Available {
		t.Fatalf("expected Usage.Available=false when omitted by provider, got %+v", res2.Usage)
	}
}

func TestHTTPOpenAICompatClient_Retries429And503RespectsRetryAfterAndThinkingToggle(t *testing.T) {
	attempts := 0
	var seenThinking any
	var seenMaxTokens any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenMaxTokens = body["max_tokens"]
		if kw, ok := body["chat_template_kwargs"]; ok {
			seenThinking = kw
		}

		if attempts == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
			return
		}
		if attempts == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"temporarily unavailable"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-retry-ok",
			"choices":[{"message":{"role":"assistant","content":"{\"answer\":\"OK [1]\",\"cited_sources\":[1],\"caveats\":[]}"}}],
			"usage":{"prompt_tokens":90,"completion_tokens":20,"total_tokens":110}
		}`))
	}))
	defer srv.Close()

	client, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider:        "nvidia",
		BaseURL:         srv.URL,
		APIKey:          "nvapi_retry_test",
		Model:           "moonshotai/kimi-k3.1-pro",
		Timeout:         5 * time.Second,
		MaxTokens:       512,
		MaxRetries:      2,
		InitialBackoff:  5 * time.Millisecond,
		MaxRetryWait:    100 * time.Millisecond,
		DisableThinking: true,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}

	res, err := client.ChatStructuredWithBudget(context.Background(), "sys", "usr", nil, 200)
	if err != nil {
		t.Fatalf("expected recovery after 429 and 503, got: %v", err)
	}
	if attempts != 3 || res.RetryCount != 2 {
		t.Fatalf("expected 3 attempts and RetryCount=2, got attempts=%d RetryCount=%d", attempts, res.RetryCount)
	}
	if seenMaxTokens != float64(200) {
		t.Fatalf("expected per-call budget max_tokens=200, got %v", seenMaxTokens)
	}
	kwMap, ok := seenThinking.(map[string]any)
	if !ok || kwMap["thinking"] != false {
		t.Fatalf("expected chat_template_kwargs.thinking=false, got %#v", seenThinking)
	}

	// Retry-After exceeding MaxRetryWait must fail fast without sleeping.
	excessiveAttempts := 0
	excessiveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		excessiveAttempts++
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer excessiveSrv.Close()

	fastClient, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider:     "nvidia",
		BaseURL:      excessiveSrv.URL,
		APIKey:       "nvapi_retry_excess",
		Model:        "moonshotai/kimi-k3.1-pro",
		Timeout:      5 * time.Second,
		MaxRetries:   2,
		MaxRetryWait: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}

	start := time.Now()
	_, excessiveErr := fastClient.ChatStructuredWithMeta(context.Background(), "sys", "usr", nil)
	if !errors.Is(excessiveErr, ErrOllamaUnavailable) || !strings.Contains(excessiveErr.Error(), "Retry-After") {
		t.Fatalf("expected fail-fast Retry-After error, got: %v", excessiveErr)
	}
	if time.Since(start) > time.Second || excessiveAttempts != 1 {
		t.Fatalf("expected fast abort in 1 attempt without sleeping 120s, took %v attempts=%d", time.Since(start), excessiveAttempts)
	}

	// Bounded retries must stop after MaxRetries even when upstream continuously returns 503.
	always503Attempts := 0
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		always503Attempts++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv503.Close()

	boundedClient, err := NewHTTPOpenAICompatClient(OpenAICompatConfig{
		Provider:       "nvidia",
		BaseURL:        srv503.URL,
		APIKey:         "nvapi_503",
		Model:          "moonshotai/kimi-k3.1-pro",
		Timeout:        5 * time.Second,
		MaxRetries:     2,
		InitialBackoff: time.Millisecond,
		MaxRetryWait:   10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}
	if _, err := boundedClient.ChatStructuredWithMeta(context.Background(), "sys", "usr", nil); !errors.Is(err, ErrOllamaUnavailable) {
		t.Fatalf("expected ErrOllamaUnavailable after max retries, got %v", err)
	}
	if always503Attempts != 3 {
		t.Fatalf("expected bounded retries (1 initial + 2 retries = 3 attempts), got %d", always503Attempts)
	}
}
