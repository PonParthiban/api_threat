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

// OllamaClient executes structured JSON chat completions against a local Ollama server.
type OllamaClient interface {
	ChatStructured(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error)
}

// OllamaMessage represents one message in an Ollama /api/chat payload.
type OllamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// OllamaOptions holds runtime inference options passed to Ollama.
type OllamaOptions struct {
	NumCtx      int     `json:"num_ctx"`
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
	Model   string        `json:"model"`
	Message OllamaMessage `json:"message"`
	Done    bool          `json:"done"`
	Error   string        `json:"error,omitempty"`
}

// HTTPOllamaClient implements OllamaClient over net/http.
type HTTPOllamaClient struct {
	baseURL    string
	model      string
	timeout    time.Duration
	keepAlive  string
	numCtx     int
	httpClient *http.Client
}

var _ OllamaClient = (*HTTPOllamaClient)(nil)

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
	if c == nil || c.httpClient == nil {
		return "", fmt.Errorf("%w: client not initialized", ErrOllamaUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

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
			Temperature: defaultOllamaTemperature,
		},
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/api/chat", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("create ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return "", context.Canceled
		}
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return "", fmt.Errorf("%w: %v", ErrOllamaTimeout, err)
		}
		return "", fmt.Errorf("%w: %v", ErrOllamaUnavailable, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxOllamaResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return "", context.Canceled
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("%w: %v", ErrOllamaTimeout, err)
		}
		return "", fmt.Errorf("%w: read response: %v", ErrOllamaUnavailable, err)
	}
	if len(respBody) > maxOllamaResponseBytes {
		return "", fmt.Errorf("%w: response exceeded %d bytes", ErrOllamaBadResponse, maxOllamaResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv ollamaChatResponse
		msg := http.StatusText(resp.StatusCode)
		if len(respBody) > 0 && json.Unmarshal(respBody, &errEnv) == nil && strings.TrimSpace(errEnv.Error) != "" {
			msg = strings.TrimSpace(errEnv.Error)
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode >= 500 || resp.StatusCode == http.StatusServiceUnavailable {
			return "", fmt.Errorf("%w: status %d: %s", ErrOllamaUnavailable, resp.StatusCode, msg)
		}
		return "", fmt.Errorf("%w: status %d: %s", ErrOllamaBadResponse, resp.StatusCode, msg)
	}

	var parsed ollamaChatResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("%w: decode response JSON: %v", ErrOllamaBadResponse, err)
	}
	if strings.TrimSpace(parsed.Error) != "" {
		return "", fmt.Errorf("%w: %s", ErrOllamaUnavailable, strings.TrimSpace(parsed.Error))
	}

	content := strings.TrimSpace(parsed.Message.Content)
	if content == "" {
		return "", fmt.Errorf("%w: empty message content", ErrOllamaBadResponse)
	}
	return content, nil
}
