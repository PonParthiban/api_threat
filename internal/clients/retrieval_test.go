package clients

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPRetrievalClient_SuccessTop3CapTimeoutAndOffline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/retrieve" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var req RetrievalQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if req.Query != "nemesiis" {
			t.Fatalf("unexpected query %q", req.Query)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total_candidates": 4,
			"results": [
				{"pulse_id":"p1","name":"One","modified":"2026-12-16T00:00:00Z","snippet":"s1","matched_on":["bm25"],"tags":[],"targeted_countries":[],"industries":[],"score":5.0},
				{"pulse_id":"p2","name":"Two","modified":"2026-12-16T00:00:00Z","snippet":"s2","matched_on":["bm25"],"tags":[],"targeted_countries":[],"industries":[],"score":4.0},
				{"pulse_id":"p3","name":"Three","modified":"2026-12-16T00:00:00Z","snippet":"s3","matched_on":["bm25"],"tags":[],"targeted_countries":[],"industries":[],"score":3.0},
				{"pulse_id":"p4","name":"Four","modified":"2026-12-16T00:00:00Z","snippet":"s4","matched_on":["bm25"],"tags":[],"targeted_countries":[],"industries":[],"score":2.0}
			]
		}`))
	}))
	defer srv.Close()

	client, err := NewHTTPRetrievalClient(srv.URL, 2*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient: %v", err)
	}

	got, err := client.RetrievePulses(context.Background(), RetrievalQueryRequest{Query: "nemesiis"})
	if err != nil {
		t.Fatalf("RetrievePulses failed: %v", err)
	}
	if len(got) != 3 || got[0].PulseID != "p1" || got[2].PulseID != "p3" {
		t.Fatalf("expected top 3 capped results, got %+v", got)
	}

	// Offline -> ErrRetrievalUnavailable
	srv.Close()
	if _, err := client.RetrievePulses(context.Background(), RetrievalQueryRequest{Query: "nemesiis"}); !errors.Is(err, ErrRetrievalUnavailable) {
		t.Fatalf("expected ErrRetrievalUnavailable when Rust server is off, got %v", err)
	}

	// Timeout -> ErrRetrievalTimeout
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	slowClient, err := NewHTTPRetrievalClient(slowSrv.URL, 35*time.Millisecond)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient slow: %v", err)
	}
	if _, err := slowClient.RetrievePulses(context.Background(), RetrievalQueryRequest{Query: "nemesiis"}); !errors.Is(err, ErrRetrievalTimeout) {
		t.Fatalf("expected ErrRetrievalTimeout, got %v", err)
	}
}
