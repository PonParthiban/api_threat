package clients

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGetPulsesPage_InitialAndNextURLs(t *testing.T) {
	var capturedURLs []string
	var capturedKeys []string

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = "https://otx.example.test/api/v1"
	client.PageLimit = 10
	client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			capturedURLs = append(capturedURLs, req.URL.String())
			capturedKeys = append(capturedKeys, req.Header.Get("X-OTX-API-KEY"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Body:       io.NopCloser(strings.NewReader(`{"count":2,"next":null,"results":[]}`)),
			}, nil
		}),
	}

	// Empty pageURL fetches initial subscribed pulses page with configured limit.
	body, err := client.GetPulsesPage(context.Background(), "")
	if err != nil {
		t.Fatalf("initial GetPulsesPage failed: %v", err)
	}
	if !strings.Contains(string(body), `"count":2`) {
		t.Fatalf("unexpected body: %s", body)
	}

	// Absolute next URL on same origin is allowed.
	if _, err := client.GetPulsesPage(context.Background(), "https://otx.example.test/api/v1/pulses/subscribed?limit=10&page=2"); err != nil {
		t.Fatalf("absolute next page failed: %v", err)
	}

	// Relative next URL resolves against BaseURL.
	if _, err := client.GetPulsesPage(context.Background(), "/api/v1/pulses/subscribed?limit=10&page=3"); err != nil {
		t.Fatalf("relative next page failed: %v", err)
	}

	wantURLs := []string{
		"https://otx.example.test/api/v1/pulses/subscribed?limit=10",
		"https://otx.example.test/api/v1/pulses/subscribed?limit=10&page=2",
		"https://otx.example.test/api/v1/pulses/subscribed?limit=10&page=3",
	}
	if len(capturedURLs) != len(wantURLs) {
		t.Fatalf("expected %d requests, got %d", len(wantURLs), len(capturedURLs))
	}
	for i, want := range wantURLs {
		if capturedURLs[i] != want {
			t.Fatalf("request %d URL: got %q, want %q", i, capturedURLs[i], want)
		}
		if capturedKeys[i] != "test-api-key" {
			t.Fatalf("request %d missing API key header: got %q", i, capturedKeys[i])
		}
	}
}

func TestGetPulsesPage_RejectsUntrustedNextOrigin(t *testing.T) {
	called := false
	client := NewAlienVaultClient("secret-key")
	client.BaseURL = "https://otx.example.test/api/v1"
	client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			called = true
			return nil, errors.New("should not execute request")
		}),
	}

	tests := []string{
		"https://evil.example.com/api/v1/pulses/subscribed?page=2",
		"http://otx.example.test/api/v1/pulses/subscribed?page=2",
		"//evil.example.com/steal",
	}

	for _, nextURL := range tests {
		_, err := client.GetPulsesPage(context.Background(), nextURL)
		if err == nil {
			t.Fatalf("expected error for untrusted origin %q, got nil", nextURL)
		}
		if called {
			t.Fatalf("HTTP transport must not be called for untrusted origin %q", nextURL)
		}
	}
}

func TestGetPulsesPage_NonOKStatusAndContextCancel(t *testing.T) {
	client := NewAlienVaultClient("test-api-key")
	client.MaxRetries = 0
	client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Context().Err() != nil {
				return nil, req.Context().Err()
			}
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Status:     "429 Too Many Requests",
				Body:       io.NopCloser(strings.NewReader(`{"detail":"rate limited"}`)),
			}, nil
		}),
	}

	if _, err := client.GetPulsesPage(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 error, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.GetPulsesPage(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestGetPulsesPage_MissingAPIKey(t *testing.T) {
	client := NewAlienVaultClient("")
	if _, err := client.GetPulsesPage(context.Background(), ""); err == nil {
		t.Fatal("expected error when API key is empty")
	}
}

func TestGetPulsesPage_429RetryAfterThenSuccess(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"rate limit"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":1,"next":null,"results":[]}`))
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.RetryBaseDelay = 5 * time.Millisecond

	body, err := client.GetPulsesPage(context.Background(), "")
	if err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if !strings.Contains(string(body), `"count":1`) {
		t.Fatalf("unexpected body: %s", body)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected 2 attempts, got %d", got)
	}
}

func TestGetPulsesPage_RetryAfterExceedsMaxWaitStopsImmediately(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"detail":"slow down"}`))
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.MaxRetryWait = 50 * time.Millisecond

	start := time.Now()
	_, err := client.GetPulsesPage(context.Background(), "")
	elapsed := time.Since(start)

	if err == nil || !strings.Contains(err.Error(), "Retry-After") {
		t.Fatalf("expected Retry-After limit error, got %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected 1 attempt without retrying early, got %d", got)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expected immediate stop without waiting, took %s", elapsed)
	}
}

func TestGetPulsesPage_401And403NoRetry(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"detail":"auth failed"}`))
		}))

		client := NewAlienVaultClient("bad-key")
		client.BaseURL = srv.URL
		client.RetryBaseDelay = 1 * time.Millisecond

		_, err := client.GetPulsesPage(context.Background(), "")
		srv.Close()

		if err == nil {
			t.Fatalf("expected error for status %d", code)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("status %d must not retry: expected 1 attempt, got %d", code, got)
		}
	}
}

func TestGetPulsesPage_5xxRetryThenSuccessAndExhaustion(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"next":null,"results":[]}`))
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.RetryBaseDelay = 1 * time.Millisecond

	if _, err := client.GetPulsesPage(context.Background(), ""); err != nil {
		t.Fatalf("expected 503 retry to succeed, got %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}

	// Persistent 502 exhausts MaxRetries (1 + MaxRetries total attempts).
	attempts.Store(0)
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvFail.Close()

	client.BaseURL = srvFail.URL
	client.MaxRetries = 2
	if _, err := client.GetPulsesPage(context.Background(), ""); err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (1 initial + 2 retries), got %d", got)
	}
}

func TestGetPulsesPage_FirstAttemptTimeoutThenRetrySucceeds(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			select {
			case <-time.After(120 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":1,"next":null,"results":[]}`))
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.RequestTimeout = 30 * time.Millisecond
	client.RetryBaseDelay = 5 * time.Millisecond
	client.MaxRetries = 1

	body, err := client.GetPulsesPage(context.Background(), "")
	if err != nil {
		t.Fatalf("expected retry after first-attempt timeout to succeed, got %v", err)
	}
	if !strings.Contains(string(body), `"count":1`) {
		t.Fatalf("unexpected body: %s", body)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected 2 attempts, got %d", got)
	}
}

func TestGetPulsesPage_MaxRetriesZeroMeansNoRetries(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.MaxRetries = 0

	if _, err := client.GetPulsesPage(context.Background(), ""); err == nil {
		t.Fatal("expected error on 500 with MaxRetries=0")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected 1 attempt with MaxRetries=0, got %d", got)
	}
}

func TestGetPulsesPage_BackoffUsesParentContextAndAbortsOnCancel(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-api-key")
	client.BaseURL = srv.URL
	client.RequestTimeout = 50 * time.Millisecond
	client.RetryBaseDelay = 2 * time.Second
	client.MaxRetries = 3

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := client.GetPulsesPage(ctx, "")
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during backoff, got %v", err)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("backoff did not abort promptly on parent ctx cancel: %s", elapsed)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected 1 attempt before parent ctx canceled backoff, got %d", got)
	}
}

func TestGetPulsesPage_CrossOriginRedirectBlocked(t *testing.T) {
	var evilCalled atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	var attempts atomic.Int32
	otxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
	}))
	defer otxSrv.Close()

	client := NewAlienVaultClient("super-secret-key")
	client.BaseURL = otxSrv.URL
	client.RetryBaseDelay = 1 * time.Millisecond

	_, err := client.GetPulsesPage(context.Background(), "")
	if err == nil || !errors.Is(err, errUntrustedOrigin) {
		t.Fatalf("expected untrusted origin redirect error, got %v", err)
	}
	if evilCalled.Load() {
		t.Fatal("redirect target on another host must never be contacted with API key")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("redirect error must not retry: expected 1 attempt, got %d", got)
	}
}

func TestGetPulsesPageSince_AppendsModifiedSinceOnlyOnInitialPage(t *testing.T) {
	var captured []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = append(captured, r.URL.RequestURI())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"next":null,"results":[]}`))
	}))
	defer srv.Close()

	client := NewAlienVaultClient("test-key")
	client.BaseURL = srv.URL
	client.PageLimit = 15

	since := time.Date(2026, 12, 16, 10, 0, 0, 0, time.FixedZone("IST", 5*3600+30*60))
	if _, err := client.GetPulsesPageSince(context.Background(), "", &since); err != nil {
		t.Fatalf("initial GetPulsesPageSince failed: %v", err)
	}
	if _, err := client.GetPulsesPageSince(context.Background(), "/pulses/subscribed?limit=15&page=2", &since); err != nil {
		t.Fatalf("next page GetPulsesPageSince failed: %v", err)
	}

	if len(captured) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(captured))
	}
	wantFirst := "/pulses/subscribed?limit=15&modified_since=2026-12-16T04%3A30%3A00Z"
	if captured[0] != wantFirst {
		t.Fatalf("first URI = %q, want %q", captured[0], wantFirst)
	}
	if captured[1] != "/pulses/subscribed?limit=15&page=2" {
		t.Fatalf("second URI = %q, expected unchanged next path", captured[1])
	}
}
