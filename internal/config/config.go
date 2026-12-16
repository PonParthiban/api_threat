
package config

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

const (
	DefaultPageLimit          = 20
	MinPageLimit              = 1
	MaxPageLimit              = 100
	DefaultMaxPages           = 0
	DefaultCollectionInterval = time.Duration(0)
	DefaultRunTimeout         = 10 * time.Minute
)

// Config holds validated collector configuration loaded from environment variables.
type Config struct {
	APIKey             string
	PageLimit          int
	MaxPages           int
	CollectionInterval time.Duration
	RunTimeout         time.Duration
}

// Load reads and validates collector configuration from .env (if present) and environment variables.
func Load() (Config, error) {
	if err := godotenv.Load(); err != nil {
		log.Println(".env file not found, checking system environment")
	}

	cfg := Config{
		APIKey:             strings.TrimSpace(os.Getenv("OTX_API_KEY")),
		PageLimit:          DefaultPageLimit,
		MaxPages:           DefaultMaxPages,
		CollectionInterval: DefaultCollectionInterval,
		RunTimeout:         DefaultRunTimeout,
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

