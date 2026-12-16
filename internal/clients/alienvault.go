
package clients

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultBaseURL        = "https://otx.alienvault.com/api/v1"
	defaultPageLimit      = 20
	defaultHTTPTimeout    = 30 * time.Second
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 1 * time.Second
	defaultMaxRetryWait   = 60 * time.Second
	maxResponseBytes      = 50 << 20 // 50 MiB safety cap per page
)

var errUntrustedOrigin = errors.New("untrusted origin")

// AlienVaultClient handles HTTP communication with the AlienVault OTX API.
type AlienVaultClient struct {
	APIKey         string
	BaseURL        string
	PageLimit      int
	MaxRetries     int
	RetryBaseDelay time.Duration
	MaxRetryWait   time.Duration
	RequestTimeout time.Duration
	HTTPClient     *http.Client
}

// NewAlienVaultClient creates an AlienVaultClient configured with default timeouts,
// retry settings, redirect protection, and page size.
func NewAlienVaultClient(apiKey string) *AlienVaultClient {
	client := &AlienVaultClient{
		APIKey:         apiKey,
		BaseURL:        defaultBaseURL,
		PageLimit:      defaultPageLimit,
		MaxRetries:     defaultMaxRetries,
		RetryBaseDelay: defaultRetryBaseDelay,
		MaxRetryWait:   defaultMaxRetryWait,
		RequestTimeout: defaultHTTPTimeout,
	}
	client.HTTPClient = &http.Client{
		CheckRedirect: client.checkRedirect,
	}
	return client
}

// GetPulses fetches the first page of subscribed pulses using a background context.
func (c *AlienVaultClient) GetPulses() ([]byte, error) {
	return c.GetPulsesPage(context.Background(), "")
}

// GetPulsesPage fetches a single page of subscribed pulses with bounded retries for
// 429, 5xx, and transient network errors. Each attempt uses RequestTimeout while
// backoff waits respect the parent ctx.
func (c *AlienVaultClient) GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error) {
	return c.GetPulsesPageSince(ctx, pageURL, nil)
}

// GetPulsesPageSince behaves like GetPulsesPage and, when pageURL is empty and
// modifiedSince is non-nil, adds the modified_since query parameter.
func (c *AlienVaultClient) GetPulsesPageSince(ctx context.Context, pageURL string, modifiedSince *time.Time) ([]byte, error) {
	if c == nil {
		return nil, errors.New("alienvault client is nil")
	}
	if strings.TrimSpace(c.APIKey) == "" {
		return nil, errors.New("alienvault API key is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	targetURL, err := c.resolvePageURL(pageURL, modifiedSince)
	if err != nil {
		return nil, err
	}

	httpClient := c.httpClientWithRedirectGuard()
	maxRetries := c.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		body, retryable, retryAfter, hasRetryAfter, err := c.doPageAttempt(ctx, httpClient, targetURL)
		if err == nil {
			return body, nil
		}
		lastErr = err

		if !retryable || attempt == maxRetries {
			return nil, lastErr
		}

		waitDuration, err := c.computeRetryWait(attempt, retryAfter, hasRetryAfter)
		if err != nil {
			return nil, err
		}

		if err := sleepWithContext(ctx, waitDuration); err != nil {
			return nil, err
		}
	}

	return nil, lastErr
}

func (c *AlienVaultClient) doPageAttempt(
	parentCtx context.Context,
	httpClient *http.Client,
	targetURL string,
) (body []byte, retryable bool, retryAfter time.Duration, hasRetryAfter bool, err error) {
	attemptCtx := parentCtx
	var cancel context.CancelFunc
	if c.RequestTimeout > 0 {
		attemptCtx, cancel = context.WithTimeout(parentCtx, c.RequestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false, 0, false, fmt.Errorf("create OTX request: %w", err)
	}
	req.Header.Set("X-OTX-API-KEY", c.APIKey)

	resp, err := httpClient.Do(req)
	if err != nil {
		// Parent cancellation or parent deadline must stop immediately without retrying.
		if parentCtx.Err() != nil {
			return nil, false, 0, false, parentCtx.Err()
		}
		return nil, isRetryableNetworkError(err), 0, false, fmt.Errorf("execute OTX request: %w", err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		if parentCtx.Err() != nil {
			return nil, false, 0, false, parentCtx.Err()
		}
		return nil, isRetryableNetworkError(readErr), 0, false, fmt.Errorf("read OTX response: %w", readErr)
	}
	if len(body) > maxResponseBytes {
		return nil, false, 0, false, fmt.Errorf("OTX response exceeded %d bytes limit", maxResponseBytes)
	}

	if resp.StatusCode == http.StatusOK {
		return body, false, 0, false, nil
	}

	statusErr := formatStatusError(resp.Status, body)
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
		ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"))
		return nil, true, ra, ok, statusErr
	}

	// Do not retry 401, 403, or other non-429 4xx responses.
	return nil, false, 0, false, statusErr
}

func (c *AlienVaultClient) computeRetryWait(attempt int, retryAfter time.Duration, hasRetryAfter bool) (time.Duration, error) {
	maxWait := c.MaxRetryWait
	if maxWait <= 0 {
		maxWait = defaultMaxRetryWait
	}

	if hasRetryAfter {
		if retryAfter > maxWait {
			return 0, fmt.Errorf("OTX Retry-After (%s) exceeds max retry wait (%s)", retryAfter, maxWait)
		}
		if retryAfter < 0 {
			return 0, nil
		}
		return retryAfter, nil
	}

	baseDelay := c.RetryBaseDelay
	if baseDelay <= 0 {
		return 0, nil
	}

	delay := baseDelay << attempt
	if delay <= 0 || delay > maxWait {
		delay = maxWait
	}
	return delay, nil
}

func (c *AlienVaultClient) httpClientWithRedirectGuard() *http.Client {
	if c.HTTPClient == nil {
		return &http.Client{
			CheckRedirect: c.checkRedirect,
		}
	}
	if c.HTTPClient.CheckRedirect != nil {
		return c.HTTPClient
	}
	clientCopy := *c.HTTPClient
	clientCopy.CheckRedirect = c.checkRedirect
	return &clientCopy
}

func (c *AlienVaultClient) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}

	parsedBase, err := c.parsedBaseURL()
	if err != nil {
		return err
	}

	// Never send X-OTX-API-KEY to a different scheme or host on redirect.
	if !strings.EqualFold(req.URL.Scheme, parsedBase.Scheme) || !strings.EqualFold(req.URL.Host, parsedBase.Host) {
		return fmt.Errorf("%w: refusing redirect to %s://%s", errUntrustedOrigin, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func (c *AlienVaultClient) parsedBaseURL() (*url.URL, error) {
	rawBase := strings.TrimRight(c.BaseURL, "/")
	if rawBase == "" {
		rawBase = defaultBaseURL
	}

	parsedBase, err := url.Parse(rawBase)
	if err != nil || parsedBase.Scheme == "" || parsedBase.Host == "" {
		return nil, fmt.Errorf("invalid OTX base URL %q", rawBase)
	}
	return parsedBase, nil
}

func (c *AlienVaultClient) resolvePageURL(pageURL string, modifiedSince *time.Time) (string, error) {
	parsedBase, err := c.parsedBaseURL()
	if err != nil {
		return "", err
	}

	if strings.TrimSpace(pageURL) == "" {
		limit := c.PageLimit
		if limit <= 0 {
			limit = defaultPageLimit
		}
		q := url.Values{}
		q.Set("limit", strconv.Itoa(limit))
		if modifiedSince != nil && !modifiedSince.IsZero() {
			q.Set("modified_since", modifiedSince.UTC().Format(time.RFC3339))
		}
		return strings.TrimRight(parsedBase.String(), "/") + "/pulses/subscribed?" + q.Encode(), nil
	}

	parsedPage, err := url.Parse(pageURL)
	if err != nil {
		return "", fmt.Errorf("invalid OTX next page URL %q: %w", pageURL, err)
	}

	resolved := parsedBase.ResolveReference(parsedPage)
	// Prevent leaking the API key if a pagination link points to a different origin.
	if !strings.EqualFold(resolved.Scheme, parsedBase.Scheme) || !strings.EqualFold(resolved.Host, parsedBase.Host) {
		return "", fmt.Errorf("%w: refusing pagination URL %s://%s", errUntrustedOrigin, resolved.Scheme, resolved.Host)
	}

	return resolved.String(), nil
}

func isRetryableNetworkError(err error) bool {
	if err == nil || errors.Is(err, errUntrustedOrigin) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE)
}

func parseRetryAfter(header string) (time.Duration, bool) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs < 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0, true
		}
		return d, true
	}
	return 0, false
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func formatStatusError(status string, body []byte) error {
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 256 {
		snippet = snippet[:256] + "..."
	}
	if snippet != "" {
		return fmt.Errorf("AlienVault API returned status %s: %s", status, snippet)
	}
	return fmt.Errorf("AlienVault API returned status: %s", status)
}
