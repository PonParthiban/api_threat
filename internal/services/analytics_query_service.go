package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/models"
)

const (
	DefaultAnalyticsDays      = 30
	MaxAnalyticsDays          = 365
	DefaultAnalyticsTypeLimit = 20
	MaxAnalyticsTypeLimit     = 100
	DefaultAnalyticsTopLimit  = 10
	MaxAnalyticsTopLimit      = 50
)

// ErrAnalyticsUnavailable indicates ClickHouse analytics is not configured or temporarily unreachable.
var ErrAnalyticsUnavailable = errors.New("analytics service unavailable")

// AnalyticsQueryService defines read-only ClickHouse threat analytics queries exposed via HTTP.
type AnalyticsQueryService interface {
	PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error)
	IndicatorTypes(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	TopMalwareFamilies(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	TopCountries(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	TopIndustries(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
}

// ClickHouseQueryService validates query parameters, enforces timeouts, and queries ClickHouse.
type ClickHouseQueryService struct {
	reader       clickhouse.AnalyticsReader
	queryTimeout time.Duration
}

var _ AnalyticsQueryService = (*ClickHouseQueryService)(nil)

// NewClickHouseQueryService constructs a ClickHouseQueryService (reader may be nil when unconfigured).
func NewClickHouseQueryService(reader clickhouse.AnalyticsReader, queryTimeout time.Duration) *ClickHouseQueryService {
	if queryTimeout <= 0 {
		queryTimeout = defaultAPIQueryTimeout
	}
	return &ClickHouseQueryService{
		reader:       reader,
		queryTimeout: queryTimeout,
	}
}

// PulsesOverTime returns deduplicated pulse counts over the trailing days window (0 means all time).
func (s *ClickHouseQueryService) PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error) {
	if days < 0 || days > MaxAnalyticsDays {
		return nil, fmt.Errorf("%w: days must be 0 (all time) or between 1 and %d", ErrInvalidInput, MaxAnalyticsDays)
	}
	if s == nil || s.reader == nil {
		return nil, ErrAnalyticsUnavailable
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	points, err := s.reader.PulsesOverTime(qCtx, days)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if points == nil {
		points = make([]models.TimelinePoint, 0)
	}
	return points, nil
}

// IndicatorTypes returns active indicator counts grouped by indicator type within the selected window.
func (s *ClickHouseQueryService) IndicatorTypes(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	return s.queryBreakdown(ctx, days, limit, MaxAnalyticsTypeLimit, func(qCtx context.Context, d, l int) ([]models.CategoryCount, error) {
		return s.reader.IndicatorTypes(qCtx, d, l)
	})
}

// TopMalwareFamilies returns top malware families by deduplicated pulse count within the selected window.
func (s *ClickHouseQueryService) TopMalwareFamilies(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	return s.queryBreakdown(ctx, days, limit, MaxAnalyticsTopLimit, func(qCtx context.Context, d, l int) ([]models.CategoryCount, error) {
		return s.reader.TopMalwareFamilies(qCtx, d, l)
	})
}

// TopCountries returns top targeted countries by deduplicated pulse count within the selected window.
func (s *ClickHouseQueryService) TopCountries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	return s.queryBreakdown(ctx, days, limit, MaxAnalyticsTopLimit, func(qCtx context.Context, d, l int) ([]models.CategoryCount, error) {
		return s.reader.TopCountries(qCtx, d, l)
	})
}

// TopIndustries returns top targeted industries by deduplicated pulse count within the selected window.
func (s *ClickHouseQueryService) TopIndustries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	return s.queryBreakdown(ctx, days, limit, MaxAnalyticsTopLimit, func(qCtx context.Context, d, l int) ([]models.CategoryCount, error) {
		return s.reader.TopIndustries(qCtx, d, l)
	})
}

func (s *ClickHouseQueryService) queryBreakdown(
	ctx context.Context,
	days int,
	limit int,
	maxLimit int,
	fn func(context.Context, int, int) ([]models.CategoryCount, error),
) ([]models.CategoryCount, error) {
	if days < 0 || days > MaxAnalyticsDays {
		return nil, fmt.Errorf("%w: days must be 0 (all time) or between 1 and %d", ErrInvalidInput, MaxAnalyticsDays)
	}
	if limit < 1 || limit > maxLimit {
		return nil, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, maxLimit)
	}
	if s == nil || s.reader == nil {
		return nil, ErrAnalyticsUnavailable
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	rows, err := fn(qCtx, days, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if rows == nil {
		rows = make([]models.CategoryCount, 0)
	}
	return rows, nil
}

func (s *ClickHouseQueryService) withQueryTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, s.queryTimeout)
}
