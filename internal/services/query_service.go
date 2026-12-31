package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

const (
	DefaultQueryLimit         = 20
	MaxQueryLimit             = 100
	DefaultRelatedPulsesLimit = 5
	MaxRelatedPulsesLimit     = 20

	defaultAPIQueryTimeout  = 5 * time.Second
	defaultHealthPingBudget = 2 * time.Second
)

// ErrInvalidInput indicates invalid query or path arguments from a caller.
var ErrInvalidInput = errors.New("invalid input")

// QueryService defines read-only operations exposed by the REST API.
type QueryService interface {
	HealthCheck(ctx context.Context) error
	ListPulses(ctx context.Context, filters models.PulseFilterParams, limit, offset int) (models.PaginatedPulses, error)
	GetPulse(ctx context.Context, id string) (models.PulseRecord, error)
	GetPulseFilterOptions(ctx context.Context) (models.PulseFilterOptions, error)
	ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error)
	LookupIndicator(ctx context.Context, value string, limit, offset int) (models.IndicatorLookupResponse, error)
	GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error)
	GetRelatedPulses(ctx context.Context, pulseID string, limit int) (models.RelatedPulsesResponse, error)
}

// PulseQueryService validates inputs, enforces query timeouts, and delegates to PulseQueryRepository.
type PulseQueryService struct {
	repo         repository.PulseQueryRepository
	queryTimeout time.Duration
}

var (
	_ QueryService           = (*PulseQueryService)(nil)
	_ repository.PulseCounter = (*PulseQueryService)(nil)
)

// NewPulseQueryService constructs a PulseQueryService with queryTimeout per DB operation.
func NewPulseQueryService(repo repository.PulseQueryRepository, queryTimeout time.Duration) *PulseQueryService {
	if queryTimeout <= 0 {
		queryTimeout = defaultAPIQueryTimeout
	}
	return &PulseQueryService{
		repo:         repo,
		queryTimeout: queryTimeout,
	}
}

// HealthCheck verifies PostgreSQL reachability within a short bounded timeout.
func (s *PulseQueryService) HealthCheck(ctx context.Context) error {
	if s == nil || s.repo == nil {
		return errors.New("query service repository is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := s.queryTimeout
	if timeout > defaultHealthPingBudget {
		timeout = defaultHealthPingBudget
	}
	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return s.repo.Ping(pingCtx)
}

// CountPulses returns the exact count of stored pulses matching filters within queryTimeout.
func (s *PulseQueryService) CountPulses(ctx context.Context, filters models.PulseFilterParams) (int, error) {
	if s == nil || s.repo == nil {
		return 0, errors.New("query service repository is nil")
	}
	if filters.ModifiedFrom != nil && filters.ModifiedTo != nil && filters.ModifiedFrom.After(*filters.ModifiedTo) {
		return 0, fmt.Errorf("%w: modified_from must be <= modified_to", ErrInvalidInput)
	}
	if filters.CollectedFrom != nil && filters.CollectedTo != nil && filters.CollectedFrom.After(*filters.CollectedTo) {
		return 0, fmt.Errorf("%w: collected_from must be <= collected_to", ErrInvalidInput)
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	if counter, ok := s.repo.(repository.PulseCounter); ok {
		return counter.CountPulses(qCtx, filters)
	}
	_, total, err := s.repo.ListPulses(qCtx, filters, 1, 0)
	return total, err
}

// ListPulses returns filtered, paginated pulses ordered newest modified first.
func (s *PulseQueryService) ListPulses(ctx context.Context, filters models.PulseFilterParams, limit, offset int) (models.PaginatedPulses, error) {
	if s == nil || s.repo == nil {
		return models.PaginatedPulses{}, errors.New("query service repository is nil")
	}
	if err := validatePagination(limit, offset); err != nil {
		return models.PaginatedPulses{}, err
	}
	if filters.ModifiedFrom != nil && filters.ModifiedTo != nil && filters.ModifiedFrom.After(*filters.ModifiedTo) {
		return models.PaginatedPulses{}, fmt.Errorf("%w: modified_from must be <= modified_to", ErrInvalidInput)
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	results, total, err := s.repo.ListPulses(qCtx, filters, limit, offset)
	if err != nil {
		return models.PaginatedPulses{}, err
	}
	if results == nil {
		results = make([]models.PulseRecord, 0)
	}

	return models.PaginatedPulses{
		Results: results,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	}, nil
}

// GetPulseFilterOptions returns distinct available filter values with pulse counts.
func (s *PulseQueryService) GetPulseFilterOptions(ctx context.Context) (models.PulseFilterOptions, error) {
	if s == nil || s.repo == nil {
		return models.PulseFilterOptions{}, errors.New("query service repository is nil")
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	opts, err := s.repo.GetPulseFilterOptions(qCtx)
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	if opts.Tags == nil {
		opts.Tags = make([]models.FilterOption, 0)
	}
	if opts.Countries == nil {
		opts.Countries = make([]models.FilterOption, 0)
	}
	if opts.Industries == nil {
		opts.Industries = make([]models.FilterOption, 0)
	}
	if opts.IndicatorTypes == nil {
		opts.IndicatorTypes = make([]models.FilterOption, 0)
	}
	if opts.MalwareFamilies == nil {
		opts.MalwareFamilies = make([]models.FilterOption, 0)
	}
	if opts.CVEs == nil {
		opts.CVEs = make([]models.FilterOption, 0)
	}
	if opts.AttackIDs == nil {
		opts.AttackIDs = make([]models.FilterOption, 0)
	}
	if opts.Authors == nil {
		opts.Authors = make([]models.FilterOption, 0)
	}
	return opts, nil
}

// GetRelatedPulses returns pulses overlapping on active IOCs, malware families, CVEs, or MITRE ATT&CK IDs.
func (s *PulseQueryService) GetRelatedPulses(ctx context.Context, pulseID string, limit int) (models.RelatedPulsesResponse, error) {
	if s == nil || s.repo == nil {
		return models.RelatedPulsesResponse{}, errors.New("query service repository is nil")
	}
	trimmedID := strings.TrimSpace(pulseID)
	if trimmedID == "" {
		return models.RelatedPulsesResponse{}, fmt.Errorf("%w: pulse id must not be empty", ErrInvalidInput)
	}
	if limit < 1 || limit > MaxRelatedPulsesLimit {
		return models.RelatedPulsesResponse{}, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxRelatedPulsesLimit)
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	results, err := s.repo.FindRelatedPulses(qCtx, trimmedID, limit)
	if err != nil {
		return models.RelatedPulsesResponse{}, err
	}
	if results == nil {
		results = make([]models.RelatedPulseMatch, 0)
	}
	return models.RelatedPulsesResponse{
		PulseID: trimmedID,
		Results: results,
		Limit:   limit,
	}, nil
}

// GetPulse returns a single pulse by ID (with canonical ATT&CK metadata) or repository.ErrNotFound.
func (s *PulseQueryService) GetPulse(ctx context.Context, id string) (models.PulseRecord, error) {
	if s == nil || s.repo == nil {
		return models.PulseRecord{}, errors.New("query service repository is nil")
	}
	trimmedID := strings.TrimSpace(id)
	if trimmedID == "" {
		return models.PulseRecord{}, fmt.Errorf("%w: pulse id must not be empty", ErrInvalidInput)
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	rec, err := s.repo.GetPulseByID(qCtx, trimmedID)
	if err != nil {
		return models.PulseRecord{}, err
	}
	rec.AttackDetails = models.BuildPulseAttackDetails(rec.AttackIDs)
	return rec, nil
}

// GetPulseTimeline returns chronological pulse and active indicator timestamps without inventing missing dates.
func (s *PulseQueryService) GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error) {
	if s == nil || s.repo == nil {
		return models.PulseTimelineResponse{}, errors.New("query service repository is nil")
	}
	trimmedID := strings.TrimSpace(pulseID)
	if trimmedID == "" {
		return models.PulseTimelineResponse{}, fmt.Errorf("%w: pulse id must not be empty", ErrInvalidInput)
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	resp, err := s.repo.GetPulseTimeline(qCtx, trimmedID)
	if err != nil {
		return models.PulseTimelineResponse{}, err
	}
	if resp.MissingTimestamps == nil {
		resp.MissingTimestamps = []string{}
	}
	if resp.Events == nil {
		resp.Events = []models.PulseTimelineEvent{}
	}
	return resp, nil
}

// ListPulseIndicators returns paginated active indicators for pulseID.
func (s *PulseQueryService) ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
	if s == nil || s.repo == nil {
		return models.PaginatedIndicators{}, errors.New("query service repository is nil")
	}
	trimmedID := strings.TrimSpace(pulseID)
	if trimmedID == "" {
		return models.PaginatedIndicators{}, fmt.Errorf("%w: pulse id must not be empty", ErrInvalidInput)
	}
	if err := validatePagination(limit, offset); err != nil {
		return models.PaginatedIndicators{}, err
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	results, total, err := s.repo.ListPulseIndicators(qCtx, trimmedID, limit, offset)
	if err != nil {
		return models.PaginatedIndicators{}, err
	}
	if results == nil {
		results = make([]models.IndicatorRecord, 0)
	}

	return models.PaginatedIndicators{
		PulseID: trimmedID,
		Results: results,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	}, nil
}

// LookupIndicator performs an exact match on non-deleted indicators and returns related pulses.
func (s *PulseQueryService) LookupIndicator(ctx context.Context, value string, limit, offset int) (models.IndicatorLookupResponse, error) {
	if s == nil || s.repo == nil {
		return models.IndicatorLookupResponse{}, errors.New("query service repository is nil")
	}
	if strings.TrimSpace(value) == "" {
		return models.IndicatorLookupResponse{}, fmt.Errorf("%w: query parameter 'value' is required", ErrInvalidInput)
	}
	if err := validatePagination(limit, offset); err != nil {
		return models.IndicatorLookupResponse{}, err
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	results, total, err := s.repo.FindPulsesByIndicatorValue(qCtx, value, limit, offset)
	if err != nil {
		return models.IndicatorLookupResponse{}, err
	}
	if results == nil {
		results = make([]models.IndicatorPulseMatch, 0)
	}
	summary, err := s.repo.GetIndicatorSummary(qCtx, value)
	if err != nil {
		return models.IndicatorLookupResponse{}, err
	}
	if summary.ObservedTypes == nil {
		summary.ObservedTypes = make([]string, 0)
	}
	if summary.TimestampSource == "" {
		summary.TimestampSource = "unavailable"
	}

	return models.IndicatorLookupResponse{
		Value:           value,
		Results:         results,
		Total:           total,
		Limit:           limit,
		Offset:          offset,
		FirstSeen:       summary.FirstSeen,
		LastSeen:        summary.LastSeen,
		TimestampSource: summary.TimestampSource,
		DistinctPulses:  summary.DistinctPulses,
		ObservedTypes:   summary.ObservedTypes,
	}, nil
}

func (s *PulseQueryService) withQueryTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, s.queryTimeout)
}

func validatePagination(limit, offset int) error {
	if limit < 1 || limit > MaxQueryLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxQueryLimit)
	}
	if offset < 0 {
		return fmt.Errorf("%w: offset must be >= 0", ErrInvalidInput)
	}
	return nil
}
