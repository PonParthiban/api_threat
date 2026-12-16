package models

import "time"

// PulseAnalyticsRow is the denormalized pulse record written to ClickHouse analytics_pulses.
type PulseAnalyticsRow struct {
	PulseID           string
	Name              string
	TLP               string
	ActivityAt        time.Time
	CreatedAt         *time.Time
	ModifiedAt        *time.Time
	Tags              []string
	TargetedCountries []string
	Industries        []string
	MalwareFamilies   []string
	AttackIDs         []string
	Adversary         string
	IndicatorCount    uint32
	Version           uint64
	SyncedAt          time.Time
}

// IndicatorAnalyticsRow is a pulse indicator (or soft-delete tombstone) written to ClickHouse pulse_indicators.
type IndicatorAnalyticsRow struct {
	PulseID     string
	IndicatorID int64
	Indicator   string
	Type        string
	IsDeleted   uint8
	CreatedAt   *time.Time
	Version     uint64
	SyncedAt    time.Time
}

// AnalyticsBackfillState tracks the durable keyset cursor for one-time resumable backfill.
type AnalyticsBackfillState struct {
	JobName     string
	LastPulseID string
	Completed   bool
	UpdatedAt   time.Time
}

// AnalyticsBatch holds ClickHouse rows extracted from a single consistent PostgreSQL snapshot.
type AnalyticsBatch struct {
	Pulses     []PulseAnalyticsRow
	Indicators []IndicatorAnalyticsRow
}

// TimelinePoint represents one daily bucket in GET /api/v1/analytics/pulses-over-time.
type TimelinePoint struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}

// CategoryCount represents a ranked count entry in analytics breakdowns.
type CategoryCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}
