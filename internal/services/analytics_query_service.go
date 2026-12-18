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
	CVETrends(ctx context.Context, days, limit int) (models.CVETrendsReport, error)
	AttackAnalytics(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error)
	IOCActivity(ctx context.Context, days, limit int) (models.IOCActivityReport, error)
	ThreatCorrelation(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error)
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

// CVETrends returns observed CVE counts, timeline buckets, and honest CVSS availability.
func (s *ClickHouseQueryService) CVETrends(ctx context.Context, days, limit int) (models.CVETrendsReport, error) {
	if err := s.validateQuery(days, limit, MaxAnalyticsTopLimit); err != nil {
		return models.CVETrendsReport{}, err
	}
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	report, err := s.reader.CVETrends(qCtx, days, limit)
	if err != nil {
		return models.CVETrendsReport{}, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if report.TopCVEs == nil {
		report.TopCVEs = make([]models.CategoryCount, 0)
	}
	if report.Timeline == nil {
		report.Timeline = make([]models.TimelinePoint, 0)
	}
	if report.SeverityDistribution == nil {
		report.SeverityDistribution = make([]models.CategoryCount, 0)
	}
	return report, nil
}

// AttackAnalytics returns MITRE ATT&CK tactic groups and top technique pulse counts.
func (s *ClickHouseQueryService) AttackAnalytics(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error) {
	if err := s.validateQuery(days, limit, MaxAnalyticsTopLimit); err != nil {
		return models.AttackAnalyticsReport{}, err
	}
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	report, err := s.reader.AttackAnalytics(qCtx, days, limit)
	if err != nil {
		return models.AttackAnalyticsReport{}, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if report.Tactics == nil {
		report.Tactics = make([]models.AttackTacticGroup, 0)
	}
	if report.TopTechniques == nil {
		report.TopTechniques = make([]models.AttackTechniqueStat, 0)
	}
	return report, nil
}

// IOCActivity returns newly observed, recurring, and inactive (soft-deleted) IOC counts.
func (s *ClickHouseQueryService) IOCActivity(ctx context.Context, days, limit int) (models.IOCActivityReport, error) {
	if err := s.validateQuery(days, limit, MaxAnalyticsTopLimit); err != nil {
		return models.IOCActivityReport{}, err
	}
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	report, err := s.reader.IOCActivity(qCtx, days, limit)
	if err != nil {
		return models.IOCActivityReport{}, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if report.TopRecurring == nil {
		report.TopRecurring = make([]models.RecurringIndicatorStat, 0)
	}
	return report, nil
}

// ThreatCorrelation returns cross-pulse correlation summary and top related pulse pairs.
func (s *ClickHouseQueryService) ThreatCorrelation(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error) {
	if err := s.validateQuery(days, limit, MaxAnalyticsTopLimit); err != nil {
		return models.ThreatCorrelationReport{}, err
	}
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	report, err := s.reader.ThreatCorrelation(qCtx, days, limit)
	if err != nil {
		return models.ThreatCorrelationReport{}, fmt.Errorf("%w: %v", ErrAnalyticsUnavailable, err)
	}
	if report.TopPairs == nil {
		report.TopPairs = make([]models.CorrelatedPulsePair, 0)
	}
	return report, nil
}

func (s *ClickHouseQueryService) validateQuery(days, limit, maxLimit int) error {
	if days < 0 || days > MaxAnalyticsDays {
		return fmt.Errorf("%w: days must be 0 (all time) or between 1 and %d", ErrInvalidInput, MaxAnalyticsDays)
	}
	if limit < 1 || limit > maxLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, maxLimit)
	}
	if s == nil || s.reader == nil {
		return ErrAnalyticsUnavailable
	}
	return nil
}

func (s *ClickHouseQueryService) queryBreakdown(
	ctx context.Context,
	days int,
	limit int,
	maxLimit int,
	fn func(context.Context, int, int) ([]models.CategoryCount, error),
) ([]models.CategoryCount, error) {
	if err := s.validateQuery(days, limit, maxLimit); err != nil {
		return nil, err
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
