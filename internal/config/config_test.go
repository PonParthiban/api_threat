package config

import (
	"testing"
	"time"
)

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("OTX_API_KEY", "test-key")
	t.Setenv("OTX_PAGE_LIMIT", "")
	t.Setenv("OTX_MAX_PAGES", "")
	t.Setenv("COLLECTION_INTERVAL", "")
	t.Setenv("COLLECTION_RUN_TIMEOUT", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if cfg.APIKey != "test-key" {
		t.Fatalf("expected APIKey 'test-key', got %q", cfg.APIKey)
	}
	if cfg.PageLimit != DefaultPageLimit {
		t.Fatalf("expected default PageLimit %d, got %d", DefaultPageLimit, cfg.PageLimit)
	}
	if cfg.MaxPages != DefaultMaxPages {
		t.Fatalf("expected default MaxPages %d, got %d", DefaultMaxPages, cfg.MaxPages)
	}
	if cfg.CollectionInterval != DefaultCollectionInterval {
		t.Fatalf("expected default CollectionInterval %s, got %s", DefaultCollectionInterval, cfg.CollectionInterval)
	}
	if cfg.RunTimeout != DefaultRunTimeout {
		t.Fatalf("expected default RunTimeout %s, got %s", DefaultRunTimeout, cfg.RunTimeout)
	}
}

func TestLoad_ValidOverrides(t *testing.T) {
	t.Setenv("OTX_API_KEY", "test-key")
	t.Setenv("OTX_PAGE_LIMIT", "50")
	t.Setenv("OTX_MAX_PAGES", "3")
	t.Setenv("COLLECTION_INTERVAL", "15m")
	t.Setenv("COLLECTION_RUN_TIMEOUT", "2m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if cfg.PageLimit != 50 {
		t.Fatalf("expected PageLimit 50, got %d", cfg.PageLimit)
	}
	if cfg.MaxPages != 3 {
		t.Fatalf("expected MaxPages 3, got %d", cfg.MaxPages)
	}
	if cfg.CollectionInterval != 15*time.Minute {
		t.Fatalf("expected CollectionInterval 15m, got %s", cfg.CollectionInterval)
	}
	if cfg.RunTimeout != 2*time.Minute {
		t.Fatalf("expected RunTimeout 2m, got %s", cfg.RunTimeout)
	}
}

func TestLoad_ValidationErrors(t *testing.T) {
	tests := []struct {
		name               string
		apiKey             string
		pageLimit          string
		maxPages           string
		collectionInterval string
		runTimeout         string
	}{
		{name: "missing api key", apiKey: ""},
		{name: "non-numeric page limit", apiKey: "k", pageLimit: "abc"},
		{name: "zero page limit", apiKey: "k", pageLimit: "0"},
		{name: "negative page limit", apiKey: "k", pageLimit: "-5"},
		{name: "excessive page limit", apiKey: "k", pageLimit: "101"},
		{name: "non-numeric max pages", apiKey: "k", pageLimit: "20", maxPages: "xyz"},
		{name: "negative max pages", apiKey: "k", pageLimit: "20", maxPages: "-1"},
		{name: "invalid collection interval", apiKey: "k", collectionInterval: "not-a-duration"},
		{name: "negative collection interval", apiKey: "k", collectionInterval: "-5s"},
		{name: "invalid run timeout", apiKey: "k", runTimeout: "bad"},
		{name: "zero run timeout", apiKey: "k", runTimeout: "0s"},
		{name: "negative run timeout", apiKey: "k", runTimeout: "-1m"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTX_API_KEY", tc.apiKey)
			t.Setenv("OTX_PAGE_LIMIT", tc.pageLimit)
			t.Setenv("OTX_MAX_PAGES", tc.maxPages)
			t.Setenv("COLLECTION_INTERVAL", tc.collectionInterval)
			t.Setenv("COLLECTION_RUN_TIMEOUT", tc.runTimeout)

			if _, err := Load(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
