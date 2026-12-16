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
	t.Setenv("COLLECTION_INITIAL_RUN_TIMEOUT", "")
	t.Setenv("COLLECTION_CHECKPOINT_OVERLAP", "")
	t.Setenv("SOFT_DELETE_REMOVED_INDICATORS", "")
	t.Setenv("OTX_INITIAL_LOOKBACK_DAYS", "")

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
	if cfg.InitialRunTimeout != DefaultInitialRunTimeout {
		t.Fatalf("expected default InitialRunTimeout %s, got %s", DefaultInitialRunTimeout, cfg.InitialRunTimeout)
	}
	if cfg.CheckpointOverlap != DefaultCheckpointOverlap {
		t.Fatalf("expected default CheckpointOverlap %s, got %s", DefaultCheckpointOverlap, cfg.CheckpointOverlap)
	}
	if cfg.SoftDeleteRemovedIndicators != DefaultSoftDeleteRemovedIndicator {
		t.Fatalf("expected default SoftDeleteRemovedIndicators %t, got %t", DefaultSoftDeleteRemovedIndicator, cfg.SoftDeleteRemovedIndicators)
	}
	if cfg.InitialLookbackDays != DefaultInitialLookbackDays {
		t.Fatalf("expected default InitialLookbackDays %d, got %d", DefaultInitialLookbackDays, cfg.InitialLookbackDays)
	}
}

func TestLoad_ValidOverrides(t *testing.T) {
	t.Setenv("OTX_API_KEY", "test-key")
	t.Setenv("OTX_PAGE_LIMIT", "50")
	t.Setenv("OTX_MAX_PAGES", "3")
	t.Setenv("COLLECTION_INTERVAL", "15m")
	t.Setenv("COLLECTION_RUN_TIMEOUT", "2m")
	t.Setenv("COLLECTION_INITIAL_RUN_TIMEOUT", "0s")
	t.Setenv("COLLECTION_CHECKPOINT_OVERLAP", "2m")
	t.Setenv("SOFT_DELETE_REMOVED_INDICATORS", "true")
	t.Setenv("OTX_INITIAL_LOOKBACK_DAYS", "7")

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
	if cfg.InitialRunTimeout != 0 {
		t.Fatalf("expected InitialRunTimeout 0, got %s", cfg.InitialRunTimeout)
	}
	if cfg.CheckpointOverlap != 2*time.Minute {
		t.Fatalf("expected CheckpointOverlap 2m, got %s", cfg.CheckpointOverlap)
	}
	if !cfg.SoftDeleteRemovedIndicators {
		t.Fatal("expected SoftDeleteRemovedIndicators=true")
	}
	if cfg.InitialLookbackDays != 7 {
		t.Fatalf("expected InitialLookbackDays 7, got %d", cfg.InitialLookbackDays)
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
		initialRunTimeout  string
		checkpointOverlap  string
		softDelete         string
		initialLookback    string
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
		{name: "invalid initial run timeout", apiKey: "k", initialRunTimeout: "bad"},
		{name: "negative initial run timeout", apiKey: "k", initialRunTimeout: "-1m"},
		{name: "invalid checkpoint overlap", apiKey: "k", checkpointOverlap: "bad"},
		{name: "negative checkpoint overlap", apiKey: "k", checkpointOverlap: "-5s"},
		{name: "invalid soft delete bool", apiKey: "k", softDelete: "maybe"},
		{name: "invalid initial lookback days", apiKey: "k", initialLookback: "abc"},
		{name: "negative initial lookback days", apiKey: "k", initialLookback: "-1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTX_API_KEY", tc.apiKey)
			t.Setenv("OTX_PAGE_LIMIT", tc.pageLimit)
			t.Setenv("OTX_MAX_PAGES", tc.maxPages)
			t.Setenv("COLLECTION_INTERVAL", tc.collectionInterval)
			t.Setenv("COLLECTION_RUN_TIMEOUT", tc.runTimeout)
			t.Setenv("COLLECTION_INITIAL_RUN_TIMEOUT", tc.initialRunTimeout)
			t.Setenv("COLLECTION_CHECKPOINT_OVERLAP", tc.checkpointOverlap)
			t.Setenv("SOFT_DELETE_REMOVED_INDICATORS", tc.softDelete)
			t.Setenv("OTX_INITIAL_LOOKBACK_DAYS", tc.initialLookback)

			if _, err := Load(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestLoadServerConfig_DefaultsAndOverrides(t *testing.T) {
	t.Setenv("SERVER_ADDR", "")
	t.Setenv("SERVER_READ_TIMEOUT", "")
	t.Setenv("SERVER_WRITE_TIMEOUT", "")
	t.Setenv("SERVER_IDLE_TIMEOUT", "")
	t.Setenv("SERVER_SHUTDOWN_TIMEOUT", "")
	t.Setenv("SERVER_QUERY_TIMEOUT", "")

	cfg, err := LoadServerConfig()
	if err != nil {
		t.Fatalf("expected nil error on defaults, got %v", err)
	}
	if cfg.ListenAddr != DefaultServerAddr {
		t.Fatalf("expected default ListenAddr %q, got %q", DefaultServerAddr, cfg.ListenAddr)
	}
	if cfg.QueryTimeout >= cfg.WriteTimeout {
		t.Fatalf("expected default QueryTimeout (%s) < WriteTimeout (%s)", cfg.QueryTimeout, cfg.WriteTimeout)
	}

	t.Setenv("SERVER_ADDR", "0.0.0.0:9090")
	t.Setenv("SERVER_READ_TIMEOUT", "5s")
	t.Setenv("SERVER_WRITE_TIMEOUT", "20s")
	t.Setenv("SERVER_IDLE_TIMEOUT", "90s")
	t.Setenv("SERVER_SHUTDOWN_TIMEOUT", "12s")
	t.Setenv("SERVER_QUERY_TIMEOUT", "8s")

	cfg2, err := LoadServerConfig()
	if err != nil {
		t.Fatalf("expected nil error on valid overrides, got %v", err)
	}
	if cfg2.ListenAddr != "0.0.0.0:9090" || cfg2.QueryTimeout != 8*time.Second || cfg2.WriteTimeout != 20*time.Second {
		t.Fatalf("unexpected overrides: %+v", cfg2)
	}
}

func TestLoadServerConfig_ValidationErrors(t *testing.T) {
	tests := []struct {
		name         string
		addr         string
		writeTimeout string
		queryTimeout string
		readTimeout  string
	}{
		{name: "invalid addr", addr: "not-host-port"},
		{name: "invalid read timeout", readTimeout: "bad"},
		{name: "zero write timeout", writeTimeout: "0s"},
		{name: "zero query timeout", queryTimeout: "0s"},
		{name: "query timeout equal to write timeout", writeTimeout: "10s", queryTimeout: "10s"},
		{name: "query timeout greater than write timeout", writeTimeout: "10s", queryTimeout: "15s"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SERVER_ADDR", tc.addr)
			t.Setenv("SERVER_READ_TIMEOUT", tc.readTimeout)
			t.Setenv("SERVER_WRITE_TIMEOUT", tc.writeTimeout)
			t.Setenv("SERVER_IDLE_TIMEOUT", "")
			t.Setenv("SERVER_SHUTDOWN_TIMEOUT", "")
			t.Setenv("SERVER_QUERY_TIMEOUT", tc.queryTimeout)

			if _, err := LoadServerConfig(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
