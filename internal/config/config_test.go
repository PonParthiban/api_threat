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

func TestLoadPublisherConfig_DefaultsAndOverrides(t *testing.T) {
	t.Setenv("KAFKA_BROKERS", "")
	t.Setenv("KAFKA_TOPIC", "")
	t.Setenv("OUTBOX_POLL_INTERVAL", "")
	t.Setenv("OUTBOX_BATCH_SIZE", "")
	t.Setenv("OUTBOX_SEND_TIMEOUT", "")
	t.Setenv("OUTBOX_RETRY_BASE_BACKOFF", "")
	t.Setenv("OUTBOX_RETRY_MAX_BACKOFF", "")
	t.Setenv("OUTBOX_ONE_SHOT", "")

	cfg, err := LoadPublisherConfig()
	if err != nil {
		t.Fatalf("expected nil error on defaults, got %v", err)
	}
	if len(cfg.Brokers) != 1 || cfg.Brokers[0] != DefaultKafkaBrokers {
		t.Fatalf("unexpected default brokers: %v", cfg.Brokers)
	}
	if cfg.Topic != DefaultKafkaTopic || cfg.PollInterval != DefaultOutboxPollInterval || cfg.BatchSize != DefaultOutboxBatchSize || cfg.OneShot {
		t.Fatalf("unexpected publisher defaults: %+v", cfg)
	}

	t.Setenv("KAFKA_BROKERS", "127.0.0.1:9092, 127.0.0.1:9093")
	t.Setenv("KAFKA_TOPIC", "otx.pulses.custom")
	t.Setenv("OUTBOX_POLL_INTERVAL", "5s")
	t.Setenv("OUTBOX_BATCH_SIZE", "100")
	t.Setenv("OUTBOX_SEND_TIMEOUT", "15s")
	t.Setenv("OUTBOX_RETRY_BASE_BACKOFF", "3s")
	t.Setenv("OUTBOX_RETRY_MAX_BACKOFF", "45s")
	t.Setenv("OUTBOX_ONE_SHOT", "true")

	cfg2, err := LoadPublisherConfig()
	if err != nil {
		t.Fatalf("expected nil error on valid overrides, got %v", err)
	}
	if len(cfg2.Brokers) != 2 || cfg2.Brokers[1] != "127.0.0.1:9093" || cfg2.Topic != "otx.pulses.custom" || !cfg2.OneShot || cfg2.BatchSize != 100 {
		t.Fatalf("unexpected publisher overrides: %+v", cfg2)
	}
}

func TestLoadPublisherConfig_ValidationErrors(t *testing.T) {
	tests := []struct {
		name        string
		brokers     string
		poll        string
		batch       string
		sendTimeout string
		baseBackoff string
		maxBackoff  string
		oneShot     string
	}{
		{name: "invalid broker address", brokers: "not-host-port"},
		{name: "empty broker list", brokers: " , "},
		{name: "zero poll interval", poll: "0s"},
		{name: "zero batch size", batch: "0"},
		{name: "excessive batch size", batch: "501"},
		{name: "invalid send timeout", sendTimeout: "bad"},
		{name: "max backoff less than base backoff", baseBackoff: "10s", maxBackoff: "5s"},
		{name: "invalid one shot bool", oneShot: "maybe"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KAFKA_BROKERS", tc.brokers)
			t.Setenv("KAFKA_TOPIC", "")
			t.Setenv("OUTBOX_POLL_INTERVAL", tc.poll)
			t.Setenv("OUTBOX_BATCH_SIZE", tc.batch)
			t.Setenv("OUTBOX_SEND_TIMEOUT", tc.sendTimeout)
			t.Setenv("OUTBOX_RETRY_BASE_BACKOFF", tc.baseBackoff)
			t.Setenv("OUTBOX_RETRY_MAX_BACKOFF", tc.maxBackoff)
			t.Setenv("OUTBOX_ONE_SHOT", tc.oneShot)

			if _, err := LoadPublisherConfig(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestLoadAnalyticsConfigs(t *testing.T) {
	t.Setenv("CLICKHOUSE_URL", "")
	t.Setenv("ANALYTICS_QUERY_TIMEOUT", "")
	cfg, err := LoadAnalyticsConfig(15 * time.Second)
	if err != nil {
		t.Fatalf("expected optional CLICKHOUSE_URL to succeed, got %v", err)
	}
	if cfg.ClickHouseURL != "" || cfg.QueryTimeout != DefaultAnalyticsQueryTimeout {
		t.Fatalf("unexpected optional analytics config: %+v", cfg)
	}

	t.Setenv("ANALYTICS_QUERY_TIMEOUT", "15s")
	if _, err := LoadAnalyticsConfig(15 * time.Second); err == nil {
		t.Fatal("expected error when ANALYTICS_QUERY_TIMEOUT >= SERVER_WRITE_TIMEOUT")
	}

	t.Setenv("CLICKHOUSE_URL", "")
	if _, err := LoadAnalyticsWorkerConfig(); err == nil {
		t.Fatal("expected error when CLICKHOUSE_URL is missing for analytics worker")
	}

	t.Setenv("CLICKHOUSE_URL", "clickhouse://127.0.0.1:9000/alienvault_analytics_test")
	t.Setenv("KAFKA_BROKERS", "127.0.0.1:9092")
	t.Setenv("KAFKA_TOPIC", "otx.pulses.events")
	t.Setenv("ANALYTICS_KAFKA_GROUP", "analytics-test")
	t.Setenv("ANALYTICS_BATCH_SIZE", "25")
	t.Setenv("ANALYTICS_FLUSH_INTERVAL", "3s")
	t.Setenv("ANALYTICS_RETRY_BACKOFF", "4s")
	t.Setenv("ANALYTICS_WRITE_TIMEOUT", "12s")
	t.Setenv("ANALYTICS_RUN_BACKFILL", "false")
	t.Setenv("ANALYTICS_BACKFILL_ONLY", "true")

	wcfg, err := LoadAnalyticsWorkerConfig()
	if err != nil {
		t.Fatalf("expected valid analytics worker config, got %v", err)
	}
	if wcfg.BatchSize != 25 || wcfg.ConsumerGroup != "analytics-test" || wcfg.RunBackfill || !wcfg.BackfillOnly {
		t.Fatalf("unexpected analytics worker config: %+v", wcfg)
	}

	t.Setenv("ANALYTICS_BATCH_SIZE", "501")
	if _, err := LoadAnalyticsWorkerConfig(); err == nil {
		t.Fatal("expected error when ANALYTICS_BATCH_SIZE exceeds maximum")
	}
}

func TestLoadOllamaConfig_DefaultsOverridesAndValidation(t *testing.T) {
	t.Setenv("OLLAMA_URL", "")
	t.Setenv("OLLAMA_MODEL", "")
	t.Setenv("OLLAMA_TIMEOUT", "")
	t.Setenv("OLLAMA_KEEP_ALIVE", "")
	t.Setenv("OLLAMA_NUM_CTX", "")
	t.Setenv("AI_ALLOWED_HOSTS", "")

	defCfg, err := LoadOllamaConfig("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("LoadOllamaConfig defaults failed: %v", err)
	}
	if defCfg.BaseURL != DefaultOllamaURL || defCfg.Model != DefaultOllamaModel || defCfg.Timeout != DefaultOllamaTimeout || defCfg.KeepAlive != DefaultOllamaKeepAlive || defCfg.NumCtx != DefaultOllamaNumCtx {
		t.Fatalf("unexpected Ollama defaults: %+v", defCfg)
	}
	if len(defCfg.AllowedHosts) < 3 {
		t.Fatalf("expected derived local AllowedHosts, got %v", defCfg.AllowedHosts)
	}

	t.Setenv("OLLAMA_URL", "http://127.0.0.1:11435/")
	t.Setenv("OLLAMA_MODEL", "qwen3.5:9b")
	t.Setenv("OLLAMA_TIMEOUT", "180s")
	t.Setenv("OLLAMA_KEEP_ALIVE", "30m")
	t.Setenv("OLLAMA_NUM_CTX", "8192")
	t.Setenv("AI_ALLOWED_HOSTS", "threatscope.local:8443")

	overCfg, err := LoadOllamaConfig("127.0.0.1:8081")
	if err != nil {
		t.Fatalf("LoadOllamaConfig overrides failed: %v", err)
	}
	if overCfg.BaseURL != "http://127.0.0.1:11435" || overCfg.Model != "qwen3.5:9b" || overCfg.Timeout != 180*time.Second || overCfg.KeepAlive != "30m" || overCfg.NumCtx != 8192 {
		t.Fatalf("unexpected Ollama overrides: %+v", overCfg)
	}

	t.Setenv("OLLAMA_TIMEOUT", "10m")
	if _, err := LoadOllamaConfig("127.0.0.1:8080"); err == nil {
		t.Fatal("expected error when OLLAMA_TIMEOUT exceeds MaxOllamaTimeout")
	}
	t.Setenv("OLLAMA_TIMEOUT", "120s")

	t.Setenv("OLLAMA_URL", "ftp://127.0.0.1:11434")
	if _, err := LoadOllamaConfig("127.0.0.1:8080"); err == nil {
		t.Fatal("expected error for non-http OLLAMA_URL")
	}
	t.Setenv("OLLAMA_URL", "http://127.0.0.1:11434")

	t.Setenv("OLLAMA_NUM_CTX", "512")
	if _, err := LoadOllamaConfig("127.0.0.1:8080"); err == nil {
		t.Fatal("expected error when OLLAMA_NUM_CTX < MinOllamaNumCtx")
	}

	t.Setenv("RETRIEVAL_URL", "")
	t.Setenv("RETRIEVAL_TIMEOUT", "")
	retDef, err := LoadRetrievalConfig()
	if err != nil {
		t.Fatalf("LoadRetrievalConfig defaults failed: %v", err)
	}
	if retDef.BaseURL != DefaultRetrievalURL || retDef.Timeout != DefaultRetrievalTimeout {
		t.Fatalf("unexpected retrieval defaults: %+v", retDef)
	}

	t.Setenv("RETRIEVAL_URL", "http://127.0.0.1:8091/")
	t.Setenv("RETRIEVAL_TIMEOUT", "8s")
	retOver, err := LoadRetrievalConfig()
	if err != nil {
		t.Fatalf("LoadRetrievalConfig overrides failed: %v", err)
	}
	if retOver.BaseURL != "http://127.0.0.1:8091" || retOver.Timeout != 8*time.Second {
		t.Fatalf("unexpected retrieval overrides: %+v", retOver)
	}

	t.Setenv("RETRIEVAL_URL", "ftp://127.0.0.1:8090")
	if _, err := LoadRetrievalConfig(); err == nil {
		t.Fatal("expected error for invalid RETRIEVAL_URL scheme")
	}
}

func TestLoadOllamaConfig_CloudProvidersNVIDIAAndMoonshot(t *testing.T) {
	t.Setenv("OLLAMA_URL", "")
	t.Setenv("OLLAMA_MODEL", "")
	t.Setenv("OLLAMA_TIMEOUT", "")
	t.Setenv("OLLAMA_KEEP_ALIVE", "")
	t.Setenv("OLLAMA_NUM_CTX", "")
	t.Setenv("NVIDIA_API_KEY", "")
	t.Setenv("NVIDIA_BASE_URL", "")
	t.Setenv("NVIDIA_MODEL", "")
	t.Setenv("MOONSHOT_API_KEY", "")
	t.Setenv("MOONSHOT_BASE_URL", "")
	t.Setenv("MOONSHOT_MODEL", "")

	// When keys are missing, cloud providers are disabled (Enabled=false) without failing config load.
	noKeysCfg, err := LoadOllamaConfig("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("LoadOllamaConfig without cloud keys failed: %v", err)
	}
	if noKeysCfg.NVIDIA.Enabled || noKeysCfg.Moonshot.Enabled {
		t.Fatalf("expected cloud providers disabled when keys are missing, got nvidia=%v moonshot=%v", noKeysCfg.NVIDIA.Enabled, noKeysCfg.Moonshot.Enabled)
	}
	if noKeysCfg.NVIDIA.BaseURL != DefaultNVIDIABaseURL || noKeysCfg.Moonshot.BaseURL != DefaultMoonshotBaseURL {
		t.Fatalf("unexpected default cloud base URLs: nvidia=%q moonshot=%q", noKeysCfg.NVIDIA.BaseURL, noKeysCfg.Moonshot.BaseURL)
	}

	// If NVIDIA_API_KEY is present without NVIDIA_MODEL, NVIDIA stays disabled cleanly (no guessed default model).
	t.Setenv("NVIDIA_API_KEY", "nvapi_test_key")
	t.Setenv("NVIDIA_MODEL", "")
	noModelCfg, err := LoadOllamaConfig("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("LoadOllamaConfig with NVIDIA_API_KEY and empty NVIDIA_MODEL failed: %v", err)
	}
	if noModelCfg.NVIDIA.Enabled || noModelCfg.NVIDIA.Model != "" {
		t.Fatalf("expected NVIDIA disabled with no guessed model when NVIDIA_MODEL is empty, got %+v", noModelCfg.NVIDIA)
	}

	// Populated keys & custom URL/model enable both providers cleanly.
	t.Setenv("NVIDIA_API_KEY", "nvapi_test_key")
	t.Setenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1/")
	t.Setenv("NVIDIA_MODEL", "moonshotai/kimi-k2-instruct")
	t.Setenv("MOONSHOT_API_KEY", "msk_test_key")
	t.Setenv("MOONSHOT_BASE_URL", "https://api.moonshot.ai/v1/")
	t.Setenv("MOONSHOT_MODEL", "kimi-k2-0711-preview")

	withKeysCfg, err := LoadOllamaConfig("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("LoadOllamaConfig with cloud keys failed: %v", err)
	}
	if !withKeysCfg.NVIDIA.Enabled || withKeysCfg.NVIDIA.BaseURL != "https://integrate.api.nvidia.com/v1" || withKeysCfg.NVIDIA.Model != "moonshotai/kimi-k2-instruct" {
		t.Fatalf("unexpected NVIDIA config: %+v", withKeysCfg.NVIDIA)
	}
	if !withKeysCfg.Moonshot.Enabled || withKeysCfg.Moonshot.BaseURL != "https://api.moonshot.ai/v1" || withKeysCfg.Moonshot.Model != "kimi-k2-0711-preview" {
		t.Fatalf("unexpected Moonshot config: %+v", withKeysCfg.Moonshot)
	}

	// Invalid cloud URL fails clearly.
	t.Setenv("NVIDIA_BASE_URL", "https://user:pass@integrate.api.nvidia.com/v1")
	if _, err := LoadOllamaConfig("127.0.0.1:8080"); err == nil {
		t.Fatal("expected error for NVIDIA_BASE_URL with embedded userinfo")
	}
}

func TestLoadAutoCollectConfig(t *testing.T) {
	if DefaultCollectionInterval != 30*time.Minute {
		t.Fatalf("expected default collection interval 30m, got %s", DefaultCollectionInterval)
	}

	t.Setenv("OTX_API_KEY", "")
	t.Setenv("AUTO_COLLECT_ENABLED", "")
	t.Setenv("COLLECTION_INTERVAL", "")
	if _, enabled, err := LoadAutoCollectConfig(); err != nil || enabled {
		t.Fatalf("expected disabled without error when OTX_API_KEY empty, got enabled=%t err=%v", enabled, err)
	}

	t.Setenv("OTX_API_KEY", "test-key")
	cfg, enabled, err := LoadAutoCollectConfig()
	if err != nil || !enabled {
		t.Fatalf("expected enabled with defaults when OTX_API_KEY set, got enabled=%t err=%v", enabled, err)
	}
	if cfg.CollectionInterval != 30*time.Minute {
		t.Fatalf("expected 30m interval, got %s", cfg.CollectionInterval)
	}

	t.Setenv("COLLECTION_INTERVAL", "0s")
	if _, enabled, err := LoadAutoCollectConfig(); err != nil || enabled {
		t.Fatalf("expected disabled when COLLECTION_INTERVAL=0s, got enabled=%t err=%v", enabled, err)
	}

	t.Setenv("COLLECTION_INTERVAL", "15m")
	t.Setenv("AUTO_COLLECT_ENABLED", "false")
	if _, enabled, err := LoadAutoCollectConfig(); err != nil || enabled {
		t.Fatalf("expected disabled when AUTO_COLLECT_ENABLED=false, got enabled=%t err=%v", enabled, err)
	}

	t.Setenv("AUTO_COLLECT_ENABLED", "not-a-bool")
	if _, _, err := LoadAutoCollectConfig(); err == nil {
		t.Fatal("expected error for invalid AUTO_COLLECT_ENABLED")
	}
}
