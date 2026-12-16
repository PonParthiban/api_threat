
package config

import (
	"errors"
	"fmt"
	"log"
	"net"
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
	DefaultCollectionInterval         = time.Duration(0)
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

