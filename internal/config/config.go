
package config

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

const (
	DefaultPageLimit                  = 20
	MinPageLimit                      = 1
	MaxPageLimit                      = 100
	DefaultMaxPages                   = 0
	DefaultCollectionInterval         = 30 * time.Minute
	DefaultAutoCollectEnabled         = true
	DefaultRunTimeout                 = 10 * time.Minute
	DefaultInitialRunTimeout          = 30 * time.Minute
	DefaultCheckpointOverlap          = 5 * time.Minute
	DefaultSoftDeleteRemovedIndicator = false
	DefaultInitialLookbackDays        = 0

	DefaultServerAddr            = "127.0.0.1:8080"
	DefaultServerReadTimeout     = 10 * time.Second
	DefaultServerWriteTimeout    = 15 * time.Second
	DefaultServerIdleTimeout     = 60 * time.Second
	DefaultServerShutdownTimeout = 10 * time.Second
	DefaultServerQueryTimeout    = 5 * time.Second

	DefaultKafkaBrokers           = "127.0.0.1:9092"
	DefaultKafkaTopic             = "otx.pulses.events"
	DefaultOutboxPollInterval     = 2 * time.Second
	DefaultOutboxBatchSize        = 50
	MaxOutboxBatchSize            = 500
	DefaultOutboxSendTimeout      = 10 * time.Second
	DefaultOutboxRetryBaseBackoff = 2 * time.Second
	DefaultOutboxRetryMaxBackoff  = 1 * time.Minute
	DefaultOutboxOneShot          = false

	DefaultAnalyticsQueryTimeout    = 5 * time.Second
	DefaultAnalyticsConsumerGroup   = "alienvault-analytics"
	DefaultAnalyticsBatchSize       = 50
	MaxAnalyticsBatchSize           = 500
	DefaultAnalyticsFlushInterval   = 2 * time.Second
	DefaultAnalyticsRetryBackoff    = 5 * time.Second
	DefaultAnalyticsWriteTimeout    = 15 * time.Second
	DefaultAnalyticsBackfillEnabled = true
	DefaultAnalyticsBackfillOnly    = false

	DefaultOllamaURL       = "http://127.0.0.1:11434"
	DefaultOllamaModel     = "qwen3.5:4b"
	DefaultOllamaTimeout   = 120 * time.Second
	MaxOllamaTimeout       = 5 * time.Minute
	DefaultOllamaKeepAlive = "10m"
	DefaultOllamaNumCtx     = 4096
	MinOllamaNumCtx         = 2048
	MaxOllamaNumCtx         = 32768
	DefaultOllamaNumPredict = 512
	MinOllamaNumPredict     = 64
	MaxOllamaNumPredict     = 4096

	DefaultMoonshotBaseURL = "https://api.moonshot.ai/v1"
	DefaultMoonshotModel   = "kimi-k2-0711-preview"
	DefaultNVIDIABaseURL   = "https://integrate.api.nvidia.com/v1"
	DefaultNVIDIAModel     = ""

	DefaultRetrievalURL     = "http://127.0.0.1:8090"
	DefaultRetrievalTimeout = 5 * time.Second
)

// ServerConfig holds validated HTTP server configuration for cmd/server.
type ServerConfig struct {
	ListenAddr      string
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	QueryTimeout    time.Duration
}

// LoadServerConfig reads and validates REST API server configuration from .env and environment variables.
func LoadServerConfig() (ServerConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := ServerConfig{
		ListenAddr:      DefaultServerAddr,
		ReadTimeout:     DefaultServerReadTimeout,
		WriteTimeout:    DefaultServerWriteTimeout,
		IdleTimeout:     DefaultServerIdleTimeout,
		ShutdownTimeout: DefaultServerShutdownTimeout,
		QueryTimeout:    DefaultServerQueryTimeout,
	}

	if rawAddr := strings.TrimSpace(os.Getenv("SERVER_ADDR")); rawAddr != "" {
		host, port, err := net.SplitHostPort(rawAddr)
		if err != nil || port == "" {
			return ServerConfig{}, fmt.Errorf("invalid SERVER_ADDR %q: expected host:port", rawAddr)
		}
		_ = host
		cfg.ListenAddr = rawAddr
	}

	var err error
	if cfg.ReadTimeout, err = parsePositiveDuration("SERVER_READ_TIMEOUT", cfg.ReadTimeout); err != nil {
		return ServerConfig{}, err
	}
	if cfg.WriteTimeout, err = parsePositiveDuration("SERVER_WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return ServerConfig{}, err
	}
	if cfg.IdleTimeout, err = parsePositiveDuration("SERVER_IDLE_TIMEOUT", cfg.IdleTimeout); err != nil {
		return ServerConfig{}, err
	}
	if cfg.ShutdownTimeout, err = parsePositiveDuration("SERVER_SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout); err != nil {
		return ServerConfig{}, err
	}
	if cfg.QueryTimeout, err = parsePositiveDuration("SERVER_QUERY_TIMEOUT", cfg.QueryTimeout); err != nil {
		return ServerConfig{}, err
	}

	if cfg.QueryTimeout >= cfg.WriteTimeout {
		return ServerConfig{}, fmt.Errorf(
			"SERVER_QUERY_TIMEOUT (%s) must be strictly less than SERVER_WRITE_TIMEOUT (%s)",
			cfg.QueryTimeout,
			cfg.WriteTimeout,
		)
	}

	return cfg, nil
}

func parsePositiveDuration(envKey string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", envKey, raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be > 0, got %s", envKey, d)
	}
	return d, nil
}

// PublisherConfig holds validated outbox publisher configuration for cmd/publisher.
type PublisherConfig struct {
	Brokers          []string
	Topic            string
	PollInterval     time.Duration
	BatchSize        int
	SendTimeout      time.Duration
	RetryBaseBackoff time.Duration
	RetryMaxBackoff  time.Duration
	OneShot          bool
}

// LoadPublisherConfig reads and validates outbox publisher configuration from .env and environment variables.
func LoadPublisherConfig() (PublisherConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := PublisherConfig{
		Brokers:          []string{DefaultKafkaBrokers},
		Topic:            DefaultKafkaTopic,
		PollInterval:     DefaultOutboxPollInterval,
		BatchSize:        DefaultOutboxBatchSize,
		SendTimeout:      DefaultOutboxSendTimeout,
		RetryBaseBackoff: DefaultOutboxRetryBaseBackoff,
		RetryMaxBackoff:  DefaultOutboxRetryMaxBackoff,
		OneShot:          DefaultOutboxOneShot,
	}

	if rawBrokers := strings.TrimSpace(os.Getenv("KAFKA_BROKERS")); rawBrokers != "" {
		brokers, err := parseKafkaBrokers(rawBrokers)
		if err != nil {
			return PublisherConfig{}, err
		}
		cfg.Brokers = brokers
	}

	if rawTopic := strings.TrimSpace(os.Getenv("KAFKA_TOPIC")); rawTopic != "" {
		cfg.Topic = rawTopic
	}

	var err error
	if cfg.PollInterval, err = parsePositiveDuration("OUTBOX_POLL_INTERVAL", cfg.PollInterval); err != nil {
		return PublisherConfig{}, err
	}

	if cfg.BatchSize, err = parseIntRangeEnv("OUTBOX_BATCH_SIZE", cfg.BatchSize, 1, MaxOutboxBatchSize); err != nil {
		return PublisherConfig{}, err
	}

	if cfg.SendTimeout, err = parsePositiveDuration("OUTBOX_SEND_TIMEOUT", cfg.SendTimeout); err != nil {
		return PublisherConfig{}, err
	}
	if cfg.RetryBaseBackoff, err = parsePositiveDuration("OUTBOX_RETRY_BASE_BACKOFF", cfg.RetryBaseBackoff); err != nil {
		return PublisherConfig{}, err
	}
	if cfg.RetryMaxBackoff, err = parsePositiveDuration("OUTBOX_RETRY_MAX_BACKOFF", cfg.RetryMaxBackoff); err != nil {
		return PublisherConfig{}, err
	}
	if cfg.RetryMaxBackoff < cfg.RetryBaseBackoff {
		return PublisherConfig{}, fmt.Errorf(
			"OUTBOX_RETRY_MAX_BACKOFF (%s) must be >= OUTBOX_RETRY_BASE_BACKOFF (%s)",
			cfg.RetryMaxBackoff,
			cfg.RetryBaseBackoff,
		)
	}

	if cfg.OneShot, err = parseBoolEnv("OUTBOX_ONE_SHOT", cfg.OneShot); err != nil {
		return PublisherConfig{}, err
	}

	return cfg, nil
}

// AnalyticsConfig holds optional ClickHouse query configuration for cmd/server.
type AnalyticsConfig struct {
	ClickHouseURL string
	QueryTimeout  time.Duration
}

// LoadAnalyticsConfig reads optional ClickHouse settings for the REST server.
func LoadAnalyticsConfig(serverWriteTimeout time.Duration) (AnalyticsConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := AnalyticsConfig{
		ClickHouseURL: strings.TrimSpace(os.Getenv("CLICKHOUSE_URL")),
		QueryTimeout:  DefaultAnalyticsQueryTimeout,
	}

	var err error
	if cfg.QueryTimeout, err = parsePositiveDuration("ANALYTICS_QUERY_TIMEOUT", cfg.QueryTimeout); err != nil {
		return AnalyticsConfig{}, err
	}
	if serverWriteTimeout > 0 && cfg.QueryTimeout >= serverWriteTimeout {
		return AnalyticsConfig{}, fmt.Errorf(
			"ANALYTICS_QUERY_TIMEOUT (%s) must be strictly less than SERVER_WRITE_TIMEOUT (%s)",
			cfg.QueryTimeout,
			serverWriteTimeout,
		)
	}

	return cfg, nil
}

// CloudAIProviderConfig holds validated optional OpenAI-compatible cloud provider settings.
type CloudAIProviderConfig struct {
	Enabled bool
	APIKey  string
	BaseURL string
	Model   string
}

// OllamaConfig holds validated AI assistant settings (local Ollama plus optional Moonshot and NVIDIA cloud providers).
type OllamaConfig struct {
	BaseURL      string
	Model        string
	Timeout      time.Duration
	KeepAlive    string
	NumCtx       int
	NumPredict   int
	AllowedHosts []string
	Moonshot     CloudAIProviderConfig
	NVIDIA       CloudAIProviderConfig
}

// LoadOllamaConfig reads and validates local Ollama settings from .env and environment variables.
func LoadOllamaConfig(listenAddr string) (OllamaConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := OllamaConfig{
		BaseURL:      DefaultOllamaURL,
		Model:        DefaultOllamaModel,
		Timeout:      DefaultOllamaTimeout,
		KeepAlive:    DefaultOllamaKeepAlive,
		NumCtx:       DefaultOllamaNumCtx,
		NumPredict:   DefaultOllamaNumPredict,
		AllowedHosts: DeriveAllowedAIHosts(listenAddr, os.Getenv("AI_ALLOWED_HOSTS")),
	}

	if rawURL := strings.TrimSpace(os.Getenv("OLLAMA_URL")); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return OllamaConfig{}, fmt.Errorf("invalid OLLAMA_URL %q: %w", rawURL, err)
		}
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return OllamaConfig{}, fmt.Errorf("invalid OLLAMA_URL %q: expected http:// or https:// URL with host", rawURL)
		}
		if parsed.User != nil {
			return OllamaConfig{}, fmt.Errorf("invalid OLLAMA_URL %q: embedded userinfo is not allowed", rawURL)
		}
		parsed.RawQuery = ""
		parsed.Fragment = ""
		cfg.BaseURL = strings.TrimRight(parsed.String(), "/")
	}

	if rawModel := strings.TrimSpace(os.Getenv("OLLAMA_MODEL")); rawModel != "" {
		cfg.Model = rawModel
	}

	var err error
	if cfg.Timeout, err = parsePositiveDuration("OLLAMA_TIMEOUT", cfg.Timeout); err != nil {
		return OllamaConfig{}, err
	}
	if cfg.Timeout > MaxOllamaTimeout {
		return OllamaConfig{}, fmt.Errorf("OLLAMA_TIMEOUT (%s) must be <= %s", cfg.Timeout, MaxOllamaTimeout)
	}

	if rawKeepAlive := strings.TrimSpace(os.Getenv("OLLAMA_KEEP_ALIVE")); rawKeepAlive != "" {
		if rawKeepAlive != "0" && rawKeepAlive != "-1" {
			d, err := time.ParseDuration(rawKeepAlive)
			if err != nil {
				return OllamaConfig{}, fmt.Errorf("invalid OLLAMA_KEEP_ALIVE %q: expected duration (e.g. 10m), 0, or -1: %w", rawKeepAlive, err)
			}
			if d <= 0 {
				return OllamaConfig{}, fmt.Errorf("OLLAMA_KEEP_ALIVE (%s) must be > 0, 0, or -1", rawKeepAlive)
			}
		}
		cfg.KeepAlive = rawKeepAlive
	}

	if cfg.NumCtx, err = parseIntRangeEnv("OLLAMA_NUM_CTX", cfg.NumCtx, MinOllamaNumCtx, MaxOllamaNumCtx); err != nil {
		return OllamaConfig{}, err
	}
	if cfg.NumPredict, err = parseIntRangeEnv("OLLAMA_NUM_PREDICT", cfg.NumPredict, MinOllamaNumPredict, MaxOllamaNumPredict); err != nil {
		return OllamaConfig{}, err
	}

	if cfg.Moonshot, err = loadCloudAIProviderConfig("MOONSHOT", DefaultMoonshotBaseURL, DefaultMoonshotModel); err != nil {
		return OllamaConfig{}, err
	}
	if cfg.NVIDIA, err = loadCloudAIProviderConfig("NVIDIA", DefaultNVIDIABaseURL, DefaultNVIDIAModel); err != nil {
		return OllamaConfig{}, err
	}

	return cfg, nil
}

func loadCloudAIProviderConfig(prefix, defaultBaseURL, defaultModel string) (CloudAIProviderConfig, error) {
	cfg := CloudAIProviderConfig{
		APIKey:  strings.TrimSpace(os.Getenv(prefix + "_API_KEY")),
		BaseURL: defaultBaseURL,
		Model:   defaultModel,
	}

	if rawURL := strings.TrimSpace(os.Getenv(prefix + "_BASE_URL")); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return CloudAIProviderConfig{}, fmt.Errorf("invalid %s_BASE_URL %q: %w", prefix, rawURL, err)
		}
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return CloudAIProviderConfig{}, fmt.Errorf("invalid %s_BASE_URL %q: expected http:// or https:// URL with host", prefix, rawURL)
		}
		if parsed.User != nil {
			return CloudAIProviderConfig{}, fmt.Errorf("invalid %s_BASE_URL %q: embedded userinfo is not allowed", prefix, rawURL)
		}
		parsed.RawQuery = ""
		parsed.Fragment = ""
		cfg.BaseURL = strings.TrimRight(parsed.String(), "/")
	}

	if rawModel := strings.TrimSpace(os.Getenv(prefix + "_MODEL")); rawModel != "" {
		cfg.Model = rawModel
	}

	cfg.Enabled = cfg.APIKey != "" && cfg.Model != ""
	return cfg, nil
}

// RetrievalConfig holds validated settings for the local Rust retrieval service.
type RetrievalConfig struct {
	BaseURL string
	Timeout time.Duration
}

// LoadRetrievalConfig reads and validates local Rust retrieval URL and timeout.
func LoadRetrievalConfig() (RetrievalConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := RetrievalConfig{
		BaseURL: DefaultRetrievalURL,
		Timeout: DefaultRetrievalTimeout,
	}

	if rawURL := strings.TrimSpace(os.Getenv("RETRIEVAL_URL")); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return RetrievalConfig{}, fmt.Errorf("invalid RETRIEVAL_URL %q: %w", rawURL, err)
		}
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return RetrievalConfig{}, fmt.Errorf("invalid RETRIEVAL_URL %q: expected http:// or https:// URL with host", rawURL)
		}
		if parsed.User != nil {
			return RetrievalConfig{}, fmt.Errorf("invalid RETRIEVAL_URL %q: embedded userinfo is not allowed", rawURL)
		}
		parsed.RawQuery = ""
		parsed.Fragment = ""
		cfg.BaseURL = strings.TrimRight(parsed.String(), "/")
	}

	var err error
	if cfg.Timeout, err = parsePositiveDuration("RETRIEVAL_TIMEOUT", cfg.Timeout); err != nil {
		return RetrievalConfig{}, err
	}

	return cfg, nil
}

// DeriveAllowedAIHosts returns normalized host[:port] values allowed on AI POST endpoints.
func DeriveAllowedAIHosts(listenAddr, extraHosts string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	add := func(h string) {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm == "" {
			return
		}
		if _, ok := seen[norm]; ok {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}

	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = DefaultServerAddr
	}
	host, port, err := net.SplitHostPort(addr)
	if err == nil && port != "" {
		if host == "" || host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || strings.EqualFold(host, "localhost") || host == "::1" {
			add(net.JoinHostPort("127.0.0.1", port))
			add(net.JoinHostPort("localhost", port))
			add(net.JoinHostPort("::1", port))
			// Include local Vite dev proxy host/ports (changeOrigin: false in web/vite.config.js).
			add("127.0.0.1:5174")
			add("localhost:5174")
			add("[::1]:5174")
		} else {
			add(net.JoinHostPort(host, port))
		}
	}

	for _, part := range strings.Split(extraHosts, ",") {
		add(part)
	}

	return out
}

// AnalyticsWorkerConfig holds validated configuration for cmd/analytics.
type AnalyticsWorkerConfig struct {
	ClickHouseURL string
	Brokers       []string
	Topic         string
	ConsumerGroup string
	BatchSize     int
	FlushInterval time.Duration
	RetryBackoff  time.Duration
	WriteTimeout  time.Duration
	RunBackfill   bool
	BackfillOnly  bool
}

// LoadAnalyticsWorkerConfig reads and validates configuration for the ClickHouse ingestion worker.
func LoadAnalyticsWorkerConfig() (AnalyticsWorkerConfig, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := AnalyticsWorkerConfig{
		ClickHouseURL: strings.TrimSpace(os.Getenv("CLICKHOUSE_URL")),
		Brokers:       []string{DefaultKafkaBrokers},
		Topic:         DefaultKafkaTopic,
		ConsumerGroup: DefaultAnalyticsConsumerGroup,
		BatchSize:     DefaultAnalyticsBatchSize,
		FlushInterval: DefaultAnalyticsFlushInterval,
		RetryBackoff:  DefaultAnalyticsRetryBackoff,
		WriteTimeout:  DefaultAnalyticsWriteTimeout,
		RunBackfill:   DefaultAnalyticsBackfillEnabled,
		BackfillOnly:  DefaultAnalyticsBackfillOnly,
	}

	if cfg.ClickHouseURL == "" {
		return AnalyticsWorkerConfig{}, errors.New("CLICKHOUSE_URL is missing")
	}

	if rawBrokers := strings.TrimSpace(os.Getenv("KAFKA_BROKERS")); rawBrokers != "" {
		brokers, err := parseKafkaBrokers(rawBrokers)
		if err != nil {
			return AnalyticsWorkerConfig{}, err
		}
		cfg.Brokers = brokers
	}
	if rawTopic := strings.TrimSpace(os.Getenv("KAFKA_TOPIC")); rawTopic != "" {
		cfg.Topic = rawTopic
	}
	if rawGroup := strings.TrimSpace(os.Getenv("ANALYTICS_KAFKA_GROUP")); rawGroup != "" {
		cfg.ConsumerGroup = rawGroup
	}

	var err error
	if cfg.BatchSize, err = parseIntRangeEnv("ANALYTICS_BATCH_SIZE", cfg.BatchSize, 1, MaxAnalyticsBatchSize); err != nil {
		return AnalyticsWorkerConfig{}, err
	}
	if cfg.FlushInterval, err = parsePositiveDuration("ANALYTICS_FLUSH_INTERVAL", cfg.FlushInterval); err != nil {
		return AnalyticsWorkerConfig{}, err
	}
	if cfg.RetryBackoff, err = parsePositiveDuration("ANALYTICS_RETRY_BACKOFF", cfg.RetryBackoff); err != nil {
		return AnalyticsWorkerConfig{}, err
	}
	if cfg.WriteTimeout, err = parsePositiveDuration("ANALYTICS_WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return AnalyticsWorkerConfig{}, err
	}
	if cfg.RunBackfill, err = parseBoolEnv("ANALYTICS_RUN_BACKFILL", cfg.RunBackfill); err != nil {
		return AnalyticsWorkerConfig{}, err
	}
	if cfg.BackfillOnly, err = parseBoolEnv("ANALYTICS_BACKFILL_ONLY", cfg.BackfillOnly); err != nil {
		return AnalyticsWorkerConfig{}, err
	}

	return cfg, nil
}

func parseKafkaBrokers(rawBrokers string) ([]string, error) {
	parts := strings.Split(rawBrokers, ",")
	brokers := make([]string, 0, len(parts))
	for _, part := range parts {
		addr := strings.TrimSpace(part)
		if addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("invalid KAFKA_BROKERS entry %q: expected host:port", addr)
		}
		brokers = append(brokers, addr)
	}
	if len(brokers) == 0 {
		return nil, errors.New("KAFKA_BROKERS must contain at least one broker address")
	}
	return brokers, nil
}

func parseIntRangeEnv(envKey string, fallback, minVal, maxVal int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", envKey, raw, err)
	}
	if val < minVal || val > maxVal {
		return 0, fmt.Errorf("%s must be between %d and %d, got %d", envKey, minVal, maxVal, val)
	}
	return val, nil
}

func parseBoolEnv(envKey string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return fallback, nil
	}
	val, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s %q: %w", envKey, raw, err)
	}
	return val, nil
}

// Config holds validated collector configuration loaded from environment variables.
type Config struct {
	APIKey                      string
	PageLimit                   int
	MaxPages                    int
	CollectionInterval          time.Duration
	RunTimeout                  time.Duration
	InitialRunTimeout           time.Duration
	CheckpointOverlap           time.Duration
	SoftDeleteRemovedIndicators bool
	InitialLookbackDays         int
}

// Load reads and validates collector configuration from .env (if present) and environment variables.
func Load() (Config, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := Config{
		APIKey:                      strings.TrimSpace(os.Getenv("OTX_API_KEY")),
		PageLimit:                   DefaultPageLimit,
		MaxPages:                    DefaultMaxPages,
		CollectionInterval:          DefaultCollectionInterval,
		RunTimeout:                  DefaultRunTimeout,
		InitialRunTimeout:           DefaultInitialRunTimeout,
		CheckpointOverlap:           DefaultCheckpointOverlap,
		SoftDeleteRemovedIndicators: DefaultSoftDeleteRemovedIndicator,
		InitialLookbackDays:         DefaultInitialLookbackDays,
	}

	if cfg.APIKey == "" {
		return Config{}, errors.New("OTX_API_KEY is missing")
	}

	if rawLimit := strings.TrimSpace(os.Getenv("OTX_PAGE_LIMIT")); rawLimit != "" {
		limit, err := strconv.Atoi(rawLimit)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OTX_PAGE_LIMIT %q: %w", rawLimit, err)
		}
		if limit < MinPageLimit || limit > MaxPageLimit {
			return Config{}, fmt.Errorf("OTX_PAGE_LIMIT must be between %d and %d, got %d", MinPageLimit, MaxPageLimit, limit)
		}
		cfg.PageLimit = limit
	}

	if rawMaxPages := strings.TrimSpace(os.Getenv("OTX_MAX_PAGES")); rawMaxPages != "" {
		maxPages, err := strconv.Atoi(rawMaxPages)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OTX_MAX_PAGES %q: %w", rawMaxPages, err)
		}
		if maxPages < 0 {
			return Config{}, fmt.Errorf("OTX_MAX_PAGES must be >= 0, got %d", maxPages)
		}
		cfg.MaxPages = maxPages
	}

	if rawInterval := strings.TrimSpace(os.Getenv("COLLECTION_INTERVAL")); rawInterval != "" {
		interval, err := time.ParseDuration(rawInterval)
		if err != nil {
			return Config{}, fmt.Errorf("invalid COLLECTION_INTERVAL %q: %w", rawInterval, err)
		}
		if interval < 0 {
			return Config{}, fmt.Errorf("COLLECTION_INTERVAL must be >= 0, got %s", interval)
		}
		cfg.CollectionInterval = interval
	}

	if rawTimeout := strings.TrimSpace(os.Getenv("COLLECTION_RUN_TIMEOUT")); rawTimeout != "" {
		timeout, err := time.ParseDuration(rawTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("invalid COLLECTION_RUN_TIMEOUT %q: %w", rawTimeout, err)
		}
		if timeout <= 0 {
			return Config{}, fmt.Errorf("COLLECTION_RUN_TIMEOUT must be > 0, got %s", timeout)
		}
		cfg.RunTimeout = timeout
	}

	if rawInitTimeout := strings.TrimSpace(os.Getenv("COLLECTION_INITIAL_RUN_TIMEOUT")); rawInitTimeout != "" {
		initTimeout, err := time.ParseDuration(rawInitTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("invalid COLLECTION_INITIAL_RUN_TIMEOUT %q: %w", rawInitTimeout, err)
		}
		if initTimeout < 0 {
			return Config{}, fmt.Errorf("COLLECTION_INITIAL_RUN_TIMEOUT must be >= 0, got %s", initTimeout)
		}
		cfg.InitialRunTimeout = initTimeout
	}

	if rawOverlap := strings.TrimSpace(os.Getenv("COLLECTION_CHECKPOINT_OVERLAP")); rawOverlap != "" {
		overlap, err := time.ParseDuration(rawOverlap)
		if err != nil {
			return Config{}, fmt.Errorf("invalid COLLECTION_CHECKPOINT_OVERLAP %q: %w", rawOverlap, err)
		}
		if overlap < 0 {
			return Config{}, fmt.Errorf("COLLECTION_CHECKPOINT_OVERLAP must be >= 0, got %s", overlap)
		}
		cfg.CheckpointOverlap = overlap
	}

	if rawSoftDelete := strings.TrimSpace(os.Getenv("SOFT_DELETE_REMOVED_INDICATORS")); rawSoftDelete != "" {
		softDelete, err := strconv.ParseBool(rawSoftDelete)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SOFT_DELETE_REMOVED_INDICATORS %q: %w", rawSoftDelete, err)
		}
		cfg.SoftDeleteRemovedIndicators = softDelete
	}

	if rawLookback := strings.TrimSpace(os.Getenv("OTX_INITIAL_LOOKBACK_DAYS")); rawLookback != "" {
		lookbackDays, err := strconv.Atoi(rawLookback)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OTX_INITIAL_LOOKBACK_DAYS %q: %w", rawLookback, err)
		}
		if lookbackDays < 0 {
			return Config{}, fmt.Errorf("OTX_INITIAL_LOOKBACK_DAYS must be >= 0, got %d", lookbackDays)
		}
		cfg.InitialLookbackDays = lookbackDays
	}

	return cfg, nil
}

// LoadAutoCollectConfig loads optional embedded background collector configuration for cmd/server.
// It keeps Enabled=false (without returning an error) when OTX_API_KEY is unset,
// AUTO_COLLECT_ENABLED=false, or COLLECTION_INTERVAL=0.
func LoadAutoCollectConfig() (Config, bool, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	autoEnabled, err := parseBoolEnv("AUTO_COLLECT_ENABLED", DefaultAutoCollectEnabled)
	if err != nil {
		return Config{}, false, err
	}
	if !autoEnabled {
		return Config{}, false, nil
	}
	if strings.TrimSpace(os.Getenv("OTX_API_KEY")) == "" {
		return Config{}, false, nil
	}

	cfg, err := Load()
	if err != nil {
		return Config{}, false, err
	}
	if cfg.CollectionInterval <= 0 {
		return cfg, false, nil
	}
	return cfg, true, nil
}

func LoadAPIKey() string {
	err := godotenv.Load()
	if err != nil {
		log.Println(".env file not found, checking system environment")
	}

	apiKey := os.Getenv("OTX_API_KEY")

	if apiKey == "" {
		log.Fatal("OTX_API_KEY is missing")
	}

	return apiKey
}

