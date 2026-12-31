package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultOllamaTemperature = 0.1
	maxOllamaResponseBytes   = 2 * 1024 * 1024
)

var (
	// ErrOllamaUnavailable indicates the local Ollama service cannot be reached or returned a server failure.
	ErrOllamaUnavailable = errors.New("ollama service unavailable")
	// ErrOllamaTimeout indicates the Ollama request exceeded its configured timeout.
	ErrOllamaTimeout = errors.New("ollama request timed out")
	// ErrOllamaBadResponse indicates Ollama returned malformed or invalid structured output.
	ErrOllamaBadResponse = errors.New("ollama returned invalid response")
)

// ChatTokenUsage captures provider-reported token counts when available.
type ChatTokenUsage struct {
	PromptTokens     int  `json:"prompt_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	TotalTokens      int  `json:"total_tokens"`
	Available        bool `json:"available"`
}

// ChatStructuredResult holds raw structured completion content, separated timings, retries, and optional token counts.
type ChatStructuredResult struct {
	Content       string
	Usage         ChatTokenUsage
	DurationMs    int64
	APIDurationMs int64
	RetryCount    int
	RetryWaitMs   int64
}

// OllamaClient executes structured JSON chat completions against an LLM provider.
type OllamaClient interface {
	ChatStructured(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error)
}

// StructuredChatTracer is optionally implemented by LLM clients to expose token usage and duration.
type StructuredChatTracer interface {
	ChatStructuredWithMeta(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (ChatStructuredResult, error)
}

// StructuredChatBudgetTracer allows callers to specify a tighter per-operation output token cap.
type StructuredChatBudgetTracer interface {
	ChatStructuredWithBudget(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage, maxTokens int) (ChatStructuredResult, error)
}

// OllamaMessage represents one message in an Ollama /api/chat payload.
type OllamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// OllamaOptions holds runtime inference options passed to Ollama.
type OllamaOptions struct {
	NumCtx      int     `json:"num_ctx"`
	NumPredict  int     `json:"num_predict,omitempty"`
	Temperature float64 `json:"temperature"`
}

// OllamaChatRequest mirrors POST /api/chat with thinking mode explicitly disabled and no tools.
type OllamaChatRequest struct {
	Model     string          `json:"model"`
	Messages  []OllamaMessage `json:"messages"`
	Stream    bool            `json:"stream"`
	Think     bool            `json:"think"`
	KeepAlive string          `json:"keep_alive,omitempty"`
	Format    json.RawMessage `json:"format,omitempty"`
	Options   OllamaOptions   `json:"options"`
}

type ollamaChatResponse struct {
	Model           string        `json:"model"`
	Message         OllamaMessage `json:"message"`
	Done            bool          `json:"done"`
	Error           string        `json:"error,omitempty"`
	PromptEvalCount *int          `json:"prompt_eval_count,omitempty"`
	EvalCount       *int          `json:"eval_count,omitempty"`
}

// HTTPOllamaClient implements OllamaClient over net/http.
type HTTPOllamaClient struct {
	baseURL    string
	model      string
	timeout    time.Duration
	keepAlive  string
	numCtx     int
	numPredict int
	httpClient *http.Client
}

var (
	_ OllamaClient               = (*HTTPOllamaClient)(nil)
	_ StructuredChatTracer       = (*HTTPOllamaClient)(nil)
	_ StructuredChatBudgetTracer = (*HTTPOllamaClient)(nil)
)

// SetNumPredict configures the default output token limit (options.num_predict) for Ollama calls.
func (c *HTTPOllamaClient) SetNumPredict(n int) {
	if c == nil || n <= 0 {
		return
	}
	c.numPredict = n
}

// NewHTTPOllamaClient constructs a local Ollama HTTP client with strict timeout and no redirects.
func NewHTTPOllamaClient(baseURL, model string, timeout time.Duration, keepAlive string, numCtx int) (*HTTPOllamaClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("parse ollama URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid ollama URL %q: expected http or https host", baseURL)
	}
	trimmedModel := strings.TrimSpace(model)
	if trimmedModel == "" {
		return nil, errors.New("ollama model must not be empty")
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if numCtx <= 0 {
		numCtx = 4096
	}

	return &HTTPOllamaClient{
		baseURL:   strings.TrimRight(parsed.String(), "/"),
		model:     trimmedModel,
		timeout:   timeout,
		keepAlive: strings.TrimSpace(keepAlive),
		numCtx:    numCtx,
		httpClient: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// ChatStructured sends a non-streaming /api/chat request with think=false and returns raw JSON message content.
func (c *HTTPOllamaClient) ChatStructured(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error) {
	res, err := c.ChatStructuredWithMeta(ctx, systemPrompt, userPrompt, schema)
	if err != nil {
		return "", err
	}
	return res.Content, nil
}

// ChatStructuredWithMeta sends a non-streaming /api/chat request and returns content alongside duration and token usage.
func (c *HTTPOllamaClient) ChatStructuredWithMeta(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (ChatStructuredResult, error) {
	return c.ChatStructuredWithBudget(ctx, systemPrompt, userPrompt, schema, 0)
}

// ChatStructuredWithBudget sends a non-streaming /api/chat request bounded by min(default num_predict, maxTokens).
func (c *HTTPOllamaClient) ChatStructuredWithBudget(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage, maxTokens int) (ChatStructuredResult, error) {
	started := time.Now()
	if c == nil || c.httpClient == nil {
		return ChatStructuredResult{DurationMs: time.Since(started).Milliseconds()}, fmt.Errorf("%w: client not initialized", ErrOllamaUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	effectiveNumPredict := c.numPredict
	if maxTokens > 0 && (effectiveNumPredict <= 0 || maxTokens < effectiveNumPredict) {
		effectiveNumPredict = maxTokens
	}

	payload := OllamaChatRequest{
		Model: c.model,
		Messages: []OllamaMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
		Stream:    false,
		Think:     false,
		KeepAlive: c.keepAlive,
		Format:    schema,
		Options: OllamaOptions{
			NumCtx:      c.numCtx,
			NumPredict:  effectiveNumPredict,
			Temperature: defaultOllamaTemperature,
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return ChatStructuredResult{}, fmt.Errorf("marshal ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/api/chat", bytes.NewReader(bodyBytes))
	if err != nil {
		return ChatStructuredResult{}, fmt.Errorf("create ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	apiStarted := time.Now()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return ChatStructuredResult{}, context.Canceled
		}
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return ChatStructuredResult{}, fmt.Errorf("%w: %v", ErrOllamaTimeout, err)
		}
		return ChatStructuredResult{}, fmt.Errorf("%w: %v", ErrOllamaUnavailable, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxOllamaResponseBytes+1))
	apiDurationMs := time.Since(apiStarted).Milliseconds()
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return ChatStructuredResult{}, context.Canceled
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return ChatStructuredResult{}, fmt.Errorf("%w: %v", ErrOllamaTimeout, err)
		}
		return ChatStructuredResult{}, fmt.Errorf("%w: read response: %v", ErrOllamaUnavailable, err)
	}
	if len(respBody) > maxOllamaResponseBytes {
		return ChatStructuredResult{}, fmt.Errorf("%w: response exceeded %d bytes", ErrOllamaBadResponse, maxOllamaResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv ollamaChatResponse
		msg := http.StatusText(resp.StatusCode)
		if len(respBody) > 0 && json.Unmarshal(respBody, &errEnv) == nil && strings.TrimSpace(errEnv.Error) != "" {
			msg = strings.TrimSpace(errEnv.Error)
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode >= 500 || resp.StatusCode == http.StatusServiceUnavailable {
			return ChatStructuredResult{}, fmt.Errorf("%w: status %d: %s", ErrOllamaUnavailable, resp.StatusCode, msg)
		}
		return ChatStructuredResult{}, fmt.Errorf("%w: status %d: %s", ErrOllamaBadResponse, resp.StatusCode, msg)
	}

	var parsed ollamaChatResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return ChatStructuredResult{}, fmt.Errorf("%w: decode response JSON: %v", ErrOllamaBadResponse, err)
	}
	if strings.TrimSpace(parsed.Error) != "" {
		return ChatStructuredResult{}, fmt.Errorf("%w: %s", ErrOllamaUnavailable, strings.TrimSpace(parsed.Error))
	}

	content := strings.TrimSpace(parsed.Message.Content)
	if content == "" {
		return ChatStructuredResult{}, fmt.Errorf("%w: empty message content", ErrOllamaBadResponse)
	}

	var usage ChatTokenUsage
	if parsed.PromptEvalCount != nil || parsed.EvalCount != nil {
		if parsed.PromptEvalCount != nil {
			usage.PromptTokens = *parsed.PromptEvalCount
		}
		if parsed.EvalCount != nil {
			usage.CompletionTokens = *parsed.EvalCount
		}
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		usage.Available = true
	}

	return ChatStructuredResult{
		Content:       content,
		Usage:         usage,
		DurationMs:    time.Since(started).Milliseconds(),
		APIDurationMs: apiDurationMs,
	}, nil
}
