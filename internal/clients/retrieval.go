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

const maxRetrievalResponseBytes = 1 * 1024 * 1024

var (
	// ErrRetrievalUnavailable indicates the Rust retrieval service cannot be reached or failed cleanly.
	ErrRetrievalUnavailable = errors.New("retrieval service unavailable")
	// ErrRetrievalTimeout indicates the retrieval request exceeded its configured timeout.
	ErrRetrievalTimeout = errors.New("retrieval request timed out")
	// ErrRetrievalBadResponse indicates the retrieval service returned invalid JSON or unexpected errors.
	ErrRetrievalBadResponse = errors.New("retrieval returned invalid response")
)

// RetrievalQueryRequest holds query and optional metadata filters sent to the Rust retrieval service.
type RetrievalQueryRequest struct {
	Query        string `json:"query"`
	Country      string `json:"country,omitempty"`
	Industry     string `json:"industry,omitempty"`
	ModifiedFrom string `json:"modified_from,omitempty"`
	ModifiedTo   string `json:"modified_to,omitempty"`
	SortBy       string `json:"sort_by,omitempty"`
}

// RetrievedPulse represents one short pulse summary returned by the Rust BM25/IOC retriever.
type RetrievedPulse struct {
	PulseID           string   `json:"pulse_id"`
	Name              string   `json:"name"`
	Modified          string   `json:"modified"`
	Snippet           string   `json:"snippet"`
	MatchedOn         []string `json:"matched_on"`
	MatchedIOCs       []string `json:"matched_iocs,omitempty"`
	MatchedCVEs       []string `json:"matched_cves,omitempty"`
	MatchedAttackIDs  []string `json:"matched_attack_ids,omitempty"`
	Tags              []string `json:"tags"`
	TargetedCountries []string `json:"targeted_countries"`
	Industries        []string `json:"industries"`
	MalwareFamilies   []string `json:"malware_families,omitempty"`
	AttackIDs         []string `json:"attack_ids,omitempty"`
	Adversary         string   `json:"adversary,omitempty"`
	Score             float64  `json:"score"`
}

type retrievalQueryResponse struct {
	Results         []RetrievedPulse `json:"results"`
	TotalCandidates int              `json:"total_candidates"`
	Error           string           `json:"error,omitempty"`
}

// RetrievalTraceResult holds retrieved hits alongside service metadata and timing.
type RetrievalTraceResult struct {
	BaseURL         string
	TotalCandidates int
	DurationMs      int64
	Hits            []RetrievedPulse
}

// RetrievalClient retrieves up to 3 relevant ThreatScope pulses for grounded Ask answers.
type RetrievalClient interface {
	RetrievePulses(ctx context.Context, req RetrievalQueryRequest) ([]RetrievedPulse, error)
}

// RetrievalTracer is optionally implemented by RetrievalClient to expose URL, candidate counts, and timing.
type RetrievalTracer interface {
	RetrievePulsesWithMeta(ctx context.Context, req RetrievalQueryRequest) (RetrievalTraceResult, error)
}

// HTTPRetrievalClient implements RetrievalClient over local net/http without redirects.
type HTTPRetrievalClient struct {
	baseURL    string
	timeout    time.Duration
	httpClient *http.Client
}

var (
	_ RetrievalClient = (*HTTPRetrievalClient)(nil)
	_ RetrievalTracer = (*HTTPRetrievalClient)(nil)
)

// NewHTTPRetrievalClient constructs an HTTP client pointing to the local Rust retrieval service.
func NewHTTPRetrievalClient(baseURL string, timeout time.Duration) (*HTTPRetrievalClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("parse retrieval URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid retrieval URL %q: expected http or https host", baseURL)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("invalid retrieval URL %q: embedded userinfo is not allowed", baseURL)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &HTTPRetrievalClient{
		baseURL: strings.TrimRight(parsed.String(), "/"),
		timeout: timeout,
		httpClient: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// RetrievePulses executes POST /retrieve and returns at most 3 retrieved pulses.
func (c *HTTPRetrievalClient) RetrievePulses(ctx context.Context, payload RetrievalQueryRequest) ([]RetrievedPulse, error) {
	res, err := c.RetrievePulsesWithMeta(ctx, payload)
	if err != nil {
		return nil, err
	}
	return res.Hits, nil
}

// RetrievePulsesWithMeta executes POST /retrieve and returns hits plus base URL, total candidates, and duration.
func (c *HTTPRetrievalClient) RetrievePulsesWithMeta(ctx context.Context, payload RetrievalQueryRequest) (RetrievalTraceResult, error) {
	started := time.Now()
	if c == nil || c.httpClient == nil {
		return RetrievalTraceResult{}, fmt.Errorf("%w: client not initialized", ErrRetrievalUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return RetrievalTraceResult{}, fmt.Errorf("marshal retrieval request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/retrieve", bytes.NewReader(bodyBytes))
	if err != nil {
		return RetrievalTraceResult{}, fmt.Errorf("create retrieval request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return RetrievalTraceResult{}, context.Canceled
		}
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return RetrievalTraceResult{}, fmt.Errorf("%w: %v", ErrRetrievalTimeout, err)
		}
		return RetrievalTraceResult{}, fmt.Errorf("%w: %v", ErrRetrievalUnavailable, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRetrievalResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return RetrievalTraceResult{}, context.Canceled
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return RetrievalTraceResult{}, fmt.Errorf("%w: %v", ErrRetrievalTimeout, err)
		}
		return RetrievalTraceResult{}, fmt.Errorf("%w: read response: %v", ErrRetrievalUnavailable, err)
	}
	if len(respBody) > maxRetrievalResponseBytes {
		return RetrievalTraceResult{}, fmt.Errorf("%w: response exceeded %d bytes", ErrRetrievalBadResponse, maxRetrievalResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv retrievalQueryResponse
		msg := http.StatusText(resp.StatusCode)
		if len(respBody) > 0 && json.Unmarshal(respBody, &errEnv) == nil && strings.TrimSpace(errEnv.Error) != "" {
			msg = strings.TrimSpace(errEnv.Error)
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusServiceUnavailable {
			return RetrievalTraceResult{}, fmt.Errorf("%w: status %d: %s", ErrRetrievalUnavailable, resp.StatusCode, msg)
		}
		return RetrievalTraceResult{}, fmt.Errorf("%w: status %d: %s", ErrRetrievalBadResponse, resp.StatusCode, msg)
	}

	var parsed retrievalQueryResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return RetrievalTraceResult{}, fmt.Errorf("%w: decode response JSON: %v", ErrRetrievalBadResponse, err)
	}
	if len(parsed.Results) > 3 {
		parsed.Results = parsed.Results[:3]
	}
	if parsed.Results == nil {
		parsed.Results = []RetrievedPulse{}
	}
	return RetrievalTraceResult{
		BaseURL:         c.baseURL,
		TotalCandidates: parsed.TotalCandidates,
		DurationMs:      time.Since(started).Milliseconds(),
		Hits:            parsed.Results,
	}, nil
}
