package config

import (
	"testing"
)

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("OTX_API_KEY", "test-key")
	t.Setenv("OTX_PAGE_LIMIT", "")
	t.Setenv("OTX_MAX_PAGES", "")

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
}

func TestLoad_ValidOverrides(t *testing.T) {
	t.Setenv("OTX_API_KEY", "test-key")
	t.Setenv("OTX_PAGE_LIMIT", "50")
	t.Setenv("OTX_MAX_PAGES", "3")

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
}

func TestLoad_ValidationErrors(t *testing.T) {
	tests := []struct {
		name      string
		apiKey    string
		pageLimit string
		maxPages  string
	}{
		{name: "missing api key", apiKey: "", pageLimit: "", maxPages: ""},
		{name: "non-numeric page limit", apiKey: "k", pageLimit: "abc", maxPages: ""},
		{name: "zero page limit", apiKey: "k", pageLimit: "0", maxPages: ""},
		{name: "negative page limit", apiKey: "k", pageLimit: "-5", maxPages: ""},
		{name: "excessive page limit", apiKey: "k", pageLimit: "101", maxPages: ""},
		{name: "non-numeric max pages", apiKey: "k", pageLimit: "20", maxPages: "xyz"},
		{name: "negative max pages", apiKey: "k", pageLimit: "20", maxPages: "-1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTX_API_KEY", tc.apiKey)
			t.Setenv("OTX_PAGE_LIMIT", tc.pageLimit)
			t.Setenv("OTX_MAX_PAGES", tc.maxPages)

			if _, err := Load(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
