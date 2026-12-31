package models

import "time"

// PulseRecord represents a stored OTX pulse returned by the REST API.
type PulseRecord struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	AuthorName        string     `json:"author_name"`
	TLP               string     `json:"tlp"`
	Created           *time.Time `json:"created"`
	Modified          *time.Time `json:"modified"`
	CollectedAt       *time.Time `json:"collected_at"`
	IndicatorCount    int        `json:"indicator_count"`
	Tags              []string   `json:"tags"`
	TargetedCountries []string   `json:"targeted_countries"`
	Industries        []string   `json:"industries"`
	MalwareFamilies   []string   `json:"malware_families"`
	AttackIDs         []string   `json:"attack_ids"`
	Adversary         string     `json:"adversary"`
	AttackDetails     []AttackTechniqueDetail `json:"attack_details,omitempty"`
}

// PulseFilterParams holds validated optional filters for GET /api/v1/pulses.
type PulseFilterParams struct {
	Search        string
	Tag           string
	Country       string
	Industry      string
	IndicatorType string
	Malware       string
	CVE           string
	AttackID      string
	Author        string
	HasMalware    bool
	ModifiedFrom  *time.Time
	ModifiedTo    *time.Time
	CollectedFrom *time.Time
	CollectedTo   *time.Time
}

// FilterOption represents a normalized filter value and the number of matching pulses.
type FilterOption struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// PulseFilterOptions lists available pulse filter values with pulse counts.
type PulseFilterOptions struct {
	Tags            []FilterOption `json:"tags"`
	Countries       []FilterOption `json:"countries"`
	Industries      []FilterOption `json:"industries"`
	IndicatorTypes  []FilterOption `json:"indicator_types"`
	MalwareFamilies []FilterOption `json:"malware_families"`
	CVEs            []FilterOption `json:"cves"`
	AttackIDs       []FilterOption `json:"attack_ids"`
	Authors         []FilterOption `json:"authors"`
}

// IndicatorRecord represents an active stored indicator returned by the REST API.
type IndicatorRecord struct {
	ID        int64      `json:"id"`
	PulseID   string     `json:"pulse_id"`
	Indicator string     `json:"indicator"`
	Type      string     `json:"type"`
	IsActive  bool       `json:"is_active"`
	Created   *time.Time `json:"created"`
}

// IndicatorPulseMatch pairs an active indicator row with its owning pulse summary.
type IndicatorPulseMatch struct {
	Indicator IndicatorRecord `json:"indicator"`
	Pulse     PulseRecord     `json:"pulse"`
}

// RelatedPulseMatch represents a pulse sharing threat intelligence with a queried pulse.
type RelatedPulseMatch struct {
	Pulse           PulseRecord `json:"pulse"`
	Score           int         `json:"score"`
	SharedIOCCount  int         `json:"shared_ioc_count"`
	SharedIOCs      []string    `json:"shared_iocs"`
	SharedMalware   []string    `json:"shared_malware"`
	SharedCVEs      []string    `json:"shared_cves"`
	SharedAttackIDs []string    `json:"shared_attack_ids"`
	Reasons         []string    `json:"reasons"`
}

// RelatedPulsesResponse is returned by GET /api/v1/pulses/{id}/related.
type RelatedPulsesResponse struct {
	PulseID string              `json:"pulse_id"`
	Results []RelatedPulseMatch `json:"results"`
	Limit   int                 `json:"limit"`
}

// PaginatedPulses is the paginated response for GET /api/v1/pulses.
type PaginatedPulses struct {
	Results []PulseRecord `json:"results"`
	Total   int           `json:"total"`
	Limit   int           `json:"limit"`
	Offset  int           `json:"offset"`
}

// PaginatedIndicators is the paginated response for GET /api/v1/pulses/{id}/indicators.
type PaginatedIndicators struct {
	PulseID string            `json:"pulse_id"`
	Results []IndicatorRecord `json:"results"`
	Total   int               `json:"total"`
	Limit   int               `json:"limit"`
	Offset  int               `json:"offset"`
}

// IndicatorLookupSummary holds cross-pulse first/last observation metadata for an exact IOC value.
type IndicatorLookupSummary struct {
	FirstSeen       *time.Time `json:"first_seen"`
	LastSeen        *time.Time `json:"last_seen"`
	TimestampSource string     `json:"timestamp_source"` // "indicator", "pulse_fallback", or "unavailable"
	DistinctPulses  int        `json:"distinct_pulses"`
	ObservedTypes   []string   `json:"observed_types"`
}

// IndicatorLookupResponse is the paginated response for GET /api/v1/indicators?value=...
type IndicatorLookupResponse struct {
	Value           string                `json:"value"`
	Results         []IndicatorPulseMatch `json:"results"`
	Total           int                   `json:"total"`
	Limit           int                   `json:"limit"`
	Offset          int                   `json:"offset"`
	FirstSeen       *time.Time            `json:"first_seen"`
	LastSeen        *time.Time            `json:"last_seen"`
	TimestampSource string                `json:"timestamp_source"`
	DistinctPulses  int                   `json:"distinct_pulses"`
	ObservedTypes   []string              `json:"observed_types"`
}

// PulseTimelineEvent represents a factual chronological pulse or indicator timestamp entry.
type PulseTimelineEvent struct {
	Timestamp      *time.Time `json:"timestamp"`
	TimestampLabel string     `json:"timestamp_label"`
	Precision      string     `json:"precision"` // "exact" or "day_bucket"
	Source         string     `json:"source"`    // "pulse" or "indicator"
	Title          string     `json:"title"`
	Detail         string     `json:"detail"`
	Count          int        `json:"count,omitempty"`
}

// PulseTimelineResponse is returned by GET /api/v1/pulses/{id}/timeline.
type PulseTimelineResponse struct {
	PulseID                    string               `json:"pulse_id"`
	PulseCreated               *time.Time           `json:"pulse_created"`
	PulseModified              *time.Time           `json:"pulse_modified"`
	PulseCollected             *time.Time           `json:"pulse_collected"`
	FirstIndicatorAt           *time.Time           `json:"first_indicator_at"`
	LastIndicatorAt            *time.Time           `json:"last_indicator_at"`
	TotalActiveIndicators      int                  `json:"total_active_indicators"`
	IndicatorsWithTimestamp    int                  `json:"indicators_with_timestamp"`
	IndicatorsMissingTimestamp int                  `json:"indicators_missing_timestamp"`
	MissingTimestamps          []string             `json:"missing_timestamps"`
	Events                     []PulseTimelineEvent `json:"events"`
}

// CollectionStatusResponse is returned by GET /api/v1/collection/status.
type CollectionStatusResponse struct {
	Source               string     `json:"source"`
	Enabled              bool       `json:"enabled"`
	Running              bool       `json:"running"`
	Status               string     `json:"status"` // "idle", "running", "ok", "error", "disabled"
	IntervalSeconds      int        `json:"interval_seconds"`
	RunCount             int64      `json:"run_count"`
	LastRunStartedAt     *time.Time `json:"last_run_started_at"`
	LastRunFinishedAt    *time.Time `json:"last_run_finished_at"`
	LastSuccessfulSyncAt *time.Time `json:"last_successful_sync_at"`
	LastModifiedSince    *time.Time `json:"last_modified_since"`
	NextRunAt            *time.Time `json:"next_run_at"`
	LastDurationMs       int64      `json:"last_duration_ms"`
	LastError            string     `json:"last_error"`
	PulsesFetched        int        `json:"pulses_fetched"`
	PulsesInserted       int        `json:"pulses_inserted"`
	PulsesUpdated        int        `json:"pulses_updated"`
	PulsesUnchanged      int        `json:"pulses_unchanged"`
	PulsesFailed         int        `json:"pulses_failed"`
}
