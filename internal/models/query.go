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
}

// PulseFilterParams holds validated optional filters for GET /api/v1/pulses.
type PulseFilterParams struct {
	Search        string
	Tag           string
	Country       string
	Industry      string
	IndicatorType string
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
	Tags           []FilterOption `json:"tags"`
	Countries      []FilterOption `json:"countries"`
	Industries     []FilterOption `json:"industries"`
	IndicatorTypes []FilterOption `json:"indicator_types"`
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

// IndicatorLookupResponse is the paginated response for GET /api/v1/indicators?value=...
type IndicatorLookupResponse struct {
	Value   string                `json:"value"`
	Results []IndicatorPulseMatch `json:"results"`
	Total   int                   `json:"total"`
	Limit   int                   `json:"limit"`
	Offset  int                   `json:"offset"`
}
