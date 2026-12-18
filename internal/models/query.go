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
	IndicatorCount    int        `json:"indicator_count"`
	Tags              []string   `json:"tags"`
	TargetedCountries []string   `json:"targeted_countries"`
	Industries        []string   `json:"industries"`
	MalwareFamilies   []string   `json:"malware_families"`
	AttackIDs         []string   `json:"attack_ids"`
	Adversary         string     `json:"adversary"`
	Severity          string                  `json:"severity"`         // Heuristic threat level (not an official CVSS score; excludes TLP)
	SeverityScore     int                     `json:"severity_score"`   // Heuristic signal points (not an official CVSS score)
	SeverityReasons   []string                `json:"severity_reasons"`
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
	Severity      string
	Author        string
	ModifiedFrom  *time.Time
	ModifiedTo    *time.Time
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
	Severities      []FilterOption `json:"severities"`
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
	FirstIndicatorAt           *time.Time           `json:"first_indicator_at"`
	LastIndicatorAt            *time.Time           `json:"last_indicator_at"`
	TotalActiveIndicators      int                  `json:"total_active_indicators"`
	IndicatorsWithTimestamp    int                  `json:"indicators_with_timestamp"`
	IndicatorsMissingTimestamp int                  `json:"indicators_missing_timestamp"`
	MissingTimestamps          []string             `json:"missing_timestamps"`
	Events                     []PulseTimelineEvent `json:"events"`
}
