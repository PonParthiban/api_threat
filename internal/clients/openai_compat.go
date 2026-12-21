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
	"strconv"
	"strings"
	"time"
)

const (
	defaultOpenAICompatTemperature    = 0.1
	defaultOpenAICompatMaxTokens      = 512
	defaultOpenAICompatMaxRetries     = 2
	defaultOpenAICompatInitialBackoff = 1 * time.Second
	defaultOpenAICompatMaxRetryWait   = 15 * time.Second
	maxOpenAICompatResponseBytes      = 2 * 1024 * 1024
)

// OpenAICompatConfig configures a reusable client for OpenAI-compatible /chat/completions providers
// such as Moonshot (Kimi) and NVIDIA NIM.
type OpenAICompatConfig struct {
	Provider        string
	BaseURL         string
	APIKey          string
	Model           string
	Timeout         time.Duration
	MaxTokens       int
	MaxRetries      int // 0 uses default (2 retries on 429/503); negative disables retries
	InitialBackoff  time.Duration
	MaxRetryWait    time.Duration
	DisableThinking bool
}

type openAICompatChatRequest struct {
	Model              string                   `json:"model"`
	Messages           []OllamaMessage          `json:"messages"`
	Stream             bool                     `json:"stream"`
	Temperature        float64                  `json:"temperature"`
	MaxTokens          int                      `json:"max_tokens,omitempty"`
	ResponseFormat     *openAICompatResponseFmt `json:"response_format,omitempty"`
	ChatTemplateKwargs map[string]bool          `json:"chat_template_kwargs,omitempty"`
}

type openAICompatResponseFmt struct {
	Type       string                  `json:"type"`
	JSONSchema *openAICompatJSONSchema `json:"json_schema,omitempty"`
}

type openAICompatJSONSchema struct {
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
}

type openAICompatChatResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     *int `json:"prompt_tokens,omitempty"`
		CompletionTokens *int `json:"completion_tokens,omitempty"`
		TotalTokens      *int `json:"total_tokens,omitempty"`
	} `json:"usage,omitempty"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

// HTTPOpenAICompatClient executes structured JSON chat completions against OpenAI-compatible cloud APIs.
type HTTPOpenAICompatClient struct {
	provider        string
	baseURL         string
	apiKey          string
	model           string
	timeout         time.Duration
	maxTokens       int
	maxRetries      int
	initialBackoff  time.Duration
	maxRetryWait    time.Duration
	disableThinking bool
	httpClient      *http.Client
}

var (
	_ OllamaClient               = (*HTTPOpenAICompatClient)(nil)
	_ StructuredChatTracer       = (*HTTPOpenAICompatClient)(nil)
	_ StructuredChatBudgetTracer = (*HTTPOpenAICompatClient)(nil)
)

// NewHTTPOpenAICompatClient validates provider credentials and builds a non-redirecting HTTP client.
func NewHTTPOpenAICompatClient(cfg OpenAICompatConfig) (*HTTPOpenAICompatClient, error) {
	provider := strings.TrimSpace(cfg.Provider)
	if provider == "" {
		provider = "openai-compat"
	}

	parsed, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil {
		return nil, fmt.Errorf("parse %s base URL: %w", provider, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid %s base URL %q: expected http or https host", provider, cfg.BaseURL)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("invalid %s base URL: embedded userinfo is not allowed", provider)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""

	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, fmt.Errorf("%s API key is missing", provider)
	}

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		return nil, fmt.Errorf("%s model must not be empty", provider)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultOpenAICompatMaxTokens
	}
	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = defaultOpenAICompatMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	initialBackoff := cfg.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultOpenAICompatInitialBackoff
	}
	maxRetryWait := cfg.MaxRetryWait
	if maxRetryWait <= 0 {
		maxRetryWait = defaultOpenAICompatMaxRetryWait
	}

	return &HTTPOpenAICompatClient{
		provider:        provider,
		baseURL:         strings.TrimRight(parsed.String(), "/"),
		apiKey:          apiKey,
		model:           model,
		timeout:         timeout,
		maxTokens:       maxTokens,
		maxRetries:      maxRetries,
		initialBackoff:  initialBackoff,
		maxRetryWait:    maxRetryWait,
		disableThinking: cfg.DisableThinking,
		httpClient: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// ChatStructured calls POST {baseURL}/chat/completions and returns raw JSON message content.
func (c *HTTPOpenAICompatClient) ChatStructured(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error) {
	res, err := c.ChatStructuredWithMeta(ctx, systemPrompt, userPrompt, schema)
	if err != nil {
		return "", err
	}
	return res.Content, nil
}

// ChatStructuredWithMeta calls POST {baseURL}/chat/completions using the client's configured maxTokens budget.
func (c *HTTPOpenAICompatClient) ChatStructuredWithMeta(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (ChatStructuredResult, error) {
	return c.ChatStructuredWithBudget(ctx, systemPrompt, userPrompt, schema, 0)
}

// ChatStructuredWithBudget executes a chat completion with bounded 429/503 retries, Retry-After support,
// separated API latency tracking, and an optional tighter per-call output token cap.
func (c *HTTPOpenAICompatClient) ChatStructuredWithBudget(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage, maxTokens int) (ChatStructuredResult, error) {
	started := time.Now()
	if c == nil || c.httpClient == nil || strings.TrimSpace(c.apiKey) == "" {
		return ChatStructuredResult{}, fmt.Errorf("%w: cloud AI client is not configured", ErrOllamaUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	effectiveMaxTokens := c.maxTokens
	if maxTokens > 0 && (effectiveMaxTokens <= 0 || maxTokens < effectiveMaxTokens) {
		effectiveMaxTokens = maxTokens
	}

	respFmt := &openAICompatResponseFmt{Type: "json_object"}
	if len(schema) > 0 {
		respFmt = &openAICompatResponseFmt{
			Type: "json_schema",
			JSONSchema: &openAICompatJSONSchema{
				Name:   "threatscope_response",
				Schema: schema,
			},
		}
	}

	useDisableThinking := c.disableThinking
	var (
		totalAPIMs  int64
		retryWaitMs int64
		retryCount  int
		respBody    []byte
		parsed      openAICompatChatResponse
	)

	for attempt := 0; ; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
		payload := openAICompatChatRequest{
			Model: c.model,
			Messages: []OllamaMessage{
				{Role: "system", Content: systemPrompt},
				{Role: "user", Content: userPrompt},
			},
			Stream:         false,
			Temperature:    defaultOpenAICompatTemperature,
			MaxTokens:      effectiveMaxTokens,
			ResponseFormat: respFmt,
		}
		if useDisableThinking {
			payload.ChatTemplateKwargs = map[string]bool{"thinking": false}
		}

		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			cancel()
			return ChatStructuredResult{}, fmt.Errorf("marshal %s request: %w", c.provider, err)
		}

		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/chat/completions", bytes.NewReader(bodyBytes))
		if err != nil {
			cancel()
			return ChatStructuredResult{}, fmt.Errorf("create %s request: %w", c.provider, err)
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		apiStart := time.Now()
		resp, err := c.httpClient.Do(req)
		if err != nil {
			cancel()
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return ChatStructuredResult{}, context.Canceled
			}
			var netErr net.Error
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
				return ChatStructuredResult{}, fmt.Errorf("%w: %s request timed out", ErrOllamaTimeout, c.provider)
			}
			return ChatStructuredResult{}, fmt.Errorf("%w: %s request failed", ErrOllamaUnavailable, c.provider)
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOpenAICompatResponseBytes+1))
		resp.Body.Close()
		cancel()
		totalAPIMs += time.Since(apiStart).Milliseconds()

		if readErr != nil {
			if errors.Is(readErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return ChatStructuredResult{}, context.Canceled
			}
			if errors.Is(readErr, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
				return ChatStructuredResult{}, fmt.Errorf("%w: %s response timed out", ErrOllamaTimeout, c.provider)
			}
			return ChatStructuredResult{}, fmt.Errorf("%w: %s read response failed", ErrOllamaUnavailable, c.provider)
		}
		if len(body) > maxOpenAICompatResponseBytes {
			return ChatStructuredResult{}, fmt.Errorf("%w: %s response exceeded %d bytes", ErrOllamaBadResponse, c.provider, maxOpenAICompatResponseBytes)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			respBody = body
			break
		}

		msg := http.StatusText(resp.StatusCode)
		var errEnv openAICompatChatResponse
		if len(body) > 0 && json.Unmarshal(body, &errEnv) == nil && errEnv.Error != nil && strings.TrimSpace(errEnv.Error.Message) != "" {
			msg = strings.ReplaceAll(strings.TrimSpace(errEnv.Error.Message), c.apiKey, "[REDACTED]")
		}

		// Forward compatibility if an upstream provider rejects chat_template_kwargs with HTTP 400.
		if resp.StatusCode == http.StatusBadRequest && useDisableThinking && strings.Contains(strings.ToLower(string(body)), "chat_template_kwargs") {
			useDisableThinking = false
			retryCount++
			continue
		}

		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable
		if retryable && attempt < c.maxRetries {
			wait, retryErr := c.computeRetryWait(ctx, resp.Header.Get("Retry-After"), attempt)
			if retryErr != nil {
				return ChatStructuredResult{}, fmt.Errorf("%w: %s status %d: %v", ErrOllamaUnavailable, c.provider, resp.StatusCode, retryErr)
			}
			retryCount++
			waitStart := time.Now()
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return ChatStructuredResult{}, fmt.Errorf("%w: %s retry aborted by deadline", ErrOllamaTimeout, c.provider)
				}
				return ChatStructuredResult{}, context.Canceled
			case <-timer.C:
			}
			retryWaitMs += time.Since(waitStart).Milliseconds()
			continue
		}

		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			return ChatStructuredResult{}, fmt.Errorf("%w: %s status %d: %s", ErrOllamaUnavailable, c.provider, resp.StatusCode, msg)
		}
		return ChatStructuredResult{}, fmt.Errorf("%w: %s status %d: %s", ErrOllamaBadResponse, c.provider, resp.StatusCode, msg)
	}

	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return ChatStructuredResult{}, fmt.Errorf("%w: %s decode response JSON: %v", ErrOllamaBadResponse, c.provider, err)
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		safeMsg := strings.ReplaceAll(strings.TrimSpace(parsed.Error.Message), c.apiKey, "[REDACTED]")
		return ChatStructuredResult{}, fmt.Errorf("%w: %s: %s", ErrOllamaUnavailable, c.provider, safeMsg)
	}
	if len(parsed.Choices) == 0 {
		return ChatStructuredResult{}, fmt.Errorf("%w: %s returned no choices", ErrOllamaBadResponse, c.provider)
	}

	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	if content == "" {
		return ChatStructuredResult{}, fmt.Errorf("%w: %s returned empty message content", ErrOllamaBadResponse, c.provider)
	}

	var usage ChatTokenUsage
	if parsed.Usage != nil {
		if parsed.Usage.PromptTokens != nil {
			usage.PromptTokens = *parsed.Usage.PromptTokens
			usage.Available = true
		}
		if parsed.Usage.CompletionTokens != nil {
			usage.CompletionTokens = *parsed.Usage.CompletionTokens
			usage.Available = true
		}
		if parsed.Usage.TotalTokens != nil {
			usage.TotalTokens = *parsed.Usage.TotalTokens
			usage.Available = true
		} else if usage.Available {
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
	}

	return ChatStructuredResult{
		Content:       content,
		Usage:         usage,
		DurationMs:    time.Since(started).Milliseconds(),
		APIDurationMs: totalAPIMs,
		RetryCount:    retryCount,
		RetryWaitMs:   retryWaitMs,
	}, nil
}

func (c *HTTPOpenAICompatClient) computeRetryWait(ctx context.Context, retryAfterHeader string, attempt int) (time.Duration, error) {
	if ra := strings.TrimSpace(retryAfterHeader); ra != "" {
		wait, ok := parseRetryAfterDelay(ra, time.Now())
		if ok {
			if wait > c.maxRetryWait {
				return 0, fmt.Errorf("Retry-After %s exceeds max retry wait %s", wait, c.maxRetryWait)
			}
			if deadline, hasDeadline := ctx.Deadline(); hasDeadline && time.Until(deadline) <= wait {
				return 0, fmt.Errorf("Retry-After %s exceeds request deadline", wait)
			}
			if wait < 0 {
				return 0, nil
			}
			return wait, nil
		}
	}

	// Bounded exponential backoff: initialBackoff * 2^attempt + small deterministic jitter.
	backoff := c.initialBackoff
	for i := 0; i < attempt; i++ {
		backoff *= 2
		if backoff >= c.maxRetryWait {
			backoff = c.maxRetryWait
			break
		}
	}
	if backoff > c.maxRetryWait {
		backoff = c.maxRetryWait
	}
	jitter := time.Duration(time.Now().UnixNano()%150) * time.Millisecond
	wait := backoff + jitter
	if wait > c.maxRetryWait {
		wait = c.maxRetryWait
	}
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		rem := time.Until(deadline)
		if rem <= 50*time.Millisecond {
			return 0, errors.New("remaining request context deadline exhausted")
		}
		if wait >= rem {
			return 0, fmt.Errorf("retry backoff %s exceeds remaining deadline", wait)
		}
	}
	return wait, nil
}

func parseRetryAfterDelay(val string, now time.Time) (time.Duration, bool) {
	if secs, err := strconv.Atoi(val); err == nil {
		return time.Duration(secs) * time.Second, true
	}
	if ts, err := http.ParseTime(val); err == nil {
		d := ts.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
