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

// CVETrendsReport summarizes CVE observations over time and honest CVSS availability.
type CVETrendsReport struct {
	TopCVEs              []CategoryCount `json:"top_cves"`
	Timeline             []TimelinePoint `json:"timeline"`
	Granularity          string          `json:"granularity"`
	PulsesWithCVEs       int64           `json:"pulses_with_cves"`
	DistinctCVECount     int64           `json:"distinct_cve_count"`
	TotalCVEObservations int64           `json:"total_cve_observations"`
	CVSSAvailable        bool            `json:"cvss_available"`
	CVSSNote             string          `json:"cvss_note"`
	SeverityDistribution []CategoryCount `json:"severity_distribution"`
}

// AttackTechniqueStat represents frequency and metadata for one MITRE ATT&CK technique ID.
type AttackTechniqueStat struct {
	AttackID   string `json:"attack_id"`
	Name       string `json:"name"`
	Tactic     string `json:"tactic"`
	PulseCount int64  `json:"pulse_count"`
}

// AttackTacticGroup aggregates deduplicated pulse counts and top techniques under one ATT&CK tactic.
type AttackTacticGroup struct {
	Tactic         string                `json:"tactic"`
	PulseCount     int64                 `json:"pulse_count"`
	TechniqueCount int64                 `json:"technique_count"`
	Techniques     []AttackTechniqueStat `json:"techniques"`
}

// AttackAnalyticsReport summarizes MITRE ATT&CK tactic distribution and top technique counts.
type AttackAnalyticsReport struct {
	Tactics            []AttackTacticGroup   `json:"tactics"`
	TopTechniques      []AttackTechniqueStat `json:"top_techniques"`
	TotalMappedPulses  int64                 `json:"total_mapped_pulses"`
	DistinctTechniques int64                 `json:"distinct_techniques"`
	MappingNote        string                `json:"mapping_note"`
}

// RecurringIndicatorStat represents an active IOC appearing across multiple pulses.
type RecurringIndicatorStat struct {
	Indicator  string `json:"indicator"`
	Type       string `json:"type"`
	PulseCount int64  `json:"pulse_count"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
}

// IOCActivityReport breaks down newly observed, recurring, and inactive (soft-deleted) indicators.
type IOCActivityReport struct {
	TotalActiveRecords  int64                    `json:"total_active_records"`
	DistinctActiveCount int64                    `json:"distinct_active_count"`
	NewlyObservedCount  int64                    `json:"newly_observed_count"`
	RecurringCount      int64                    `json:"recurring_count"`
	SinglePulseCount    int64                    `json:"single_pulse_count"`
	InactiveSoftDeleted int64                    `json:"inactive_soft_deleted"`
	NewWindowDays       int                      `json:"new_window_days"`
	ActivityNote        string                   `json:"activity_note"`
	TopRecurring        []RecurringIndicatorStat `json:"top_recurring"`
}

// CorrelationSignalSummary counts pulses participating in cross-pulse intelligence relationships.
type CorrelationSignalSummary struct {
	TotalPairs           int64 `json:"total_pairs"`
	PulsesLinkedByIOCs   int64 `json:"pulses_linked_by_iocs"`
	PulsesLinkedByMalware int64 `json:"pulses_linked_by_malware"`
	PulsesLinkedByCVEs   int64 `json:"pulses_linked_by_cves"`
	PulsesLinkedByAttack int64 `json:"pulses_linked_by_attack"`
}

// CorrelatedPulsePair describes two distinct pulses linked by shared IOCs, malware, CVEs, or ATT&CK IDs.
type CorrelatedPulsePair struct {
	PulseAID           string   `json:"pulse_a_id"`
	PulseAName         string   `json:"pulse_a_name"`
	PulseBID           string   `json:"pulse_b_id"`
	PulseBName         string   `json:"pulse_b_name"`
	SharedIOCCount     int64    `json:"shared_ioc_count"`
	SharedMalwareCount int64    `json:"shared_malware_count"`
	SharedCVECount     int64    `json:"shared_cve_count"`
	SharedAttackCount  int64    `json:"shared_attack_count"`
	Score              int64    `json:"score"`
	SharedMalware      []string `json:"shared_malware"`
	SharedCVEs         []string `json:"shared_cves"`
	SharedAttackIDs    []string `json:"shared_attack_ids"`
}

// ThreatCorrelationReport summarizes cross-pulse correlation drivers and strongest pulse pairs.
type ThreatCorrelationReport struct {
	Summary  CorrelationSignalSummary `json:"summary"`
	TopPairs []CorrelatedPulsePair    `json:"top_pairs"`
}
