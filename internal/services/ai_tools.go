package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

const (
	ToolSearchPulses         = "search_pulses"
	ToolGetPulseDetails      = "get_pulse_details"
	ToolSearchIndicators     = "search_indicators"
	ToolCountPulses          = "count_pulses"
	ToolGetThreatStatistics  = "get_threat_statistics"
	ToolGetCollectionStatus  = "get_collection_status"

	MaxToolSteps        = 3
	MaxToolCalls        = 4
	DefaultToolTimeout  = 5 * time.Second
	MaxToolArgsBytes    = 4 * 1024
	MaxToolResultBytes  = 12 * 1024
	maxToolListItems    = 5
	maxToolIOCItems     = 15
	maxToolRelatedItems = 5
)

var (
	validPulseIDRe      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}$`)
	validYYYYMMDDRe     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	validToolAttackIDRe = regexp.MustCompile(`^(?i)[TSG]\d{4}(?:\.\d{3})?$`)
	validToolCVERe      = regexp.MustCompile(`^(?i)CVE-\d{4}-\d{4,7}$`)
	suspiciousSQLRe     = regexp.MustCompile(`(?i)(?:;\s*(?:drop|delete|insert|update|alter|truncate|grant|revoke)|--\s|\bunion\s+select\b|\bpg_sleep\b)`)
)

// ToolDefinition describes one allowlisted read-only ThreatScope tool and its strict JSON schema.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Store       string          `json:"store"`
	Parameters  json.RawMessage `json:"parameters"`
}

// ToolExecutionOutcome represents the sanitized, bounded result of executing one read-only tool.
type ToolExecutionOutcome struct {
	ToolName      string
	SourceStore   string
	Payload       any
	JSON          string
	DurationMs    int64
	ResultBytes   int
	Error         string
	BlockedReason string
	Retryable     bool
}

// ThreatScopeToolRegistry holds read-only dependencies backing the 6 allowlisted ThreatScope tools.
type ThreatScopeToolRegistry struct {
	queries    QueryService
	retrieval  clients.RetrievalClient
	analytics  AnalyticsQueryService
	collection CollectionStatusProvider
	timeout    time.Duration
}

// NewThreatScopeToolRegistry builds a read-only tool registry wrapping existing ThreatScope services.
func NewThreatScopeToolRegistry(
	queries QueryService,
	retrieval clients.RetrievalClient,
	analytics AnalyticsQueryService,
	collection CollectionStatusProvider,
	timeout time.Duration,
) *ThreatScopeToolRegistry {
	if timeout <= 0 {
		timeout = DefaultToolTimeout
	}
	return &ThreatScopeToolRegistry{
		queries:    queries,
		retrieval:  retrieval,
		analytics:  analytics,
		collection: collection,
		timeout:    timeout,
	}
}

// Definitions returns strict JSON schemas for all allowlisted read-only tools.
func (r *ThreatScopeToolRegistry) Definitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        ToolSearchPulses,
			Description: "Search threat pulses using keywords, exact IOC/CVE/ATT&CK IDs, dates, country, industry, or malware family.",
			Store:       "rust_retrieval",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"properties": {
					"query": { "type": "string" },
					"country": { "type": "string" },
					"industry": { "type": "string" },
					"malware": { "type": "string" },
					"modified_from": { "type": "string" },
					"modified_to": { "type": "string" },
					"sort_by": { "type": "string", "enum": ["", "relevance", "recent"] },
					"limit": { "type": "integer", "minimum": 1, "maximum": 5 }
				}
			}`),
		},
		{
			Name:        ToolGetPulseDetails,
			Description: "Retrieve full metadata, timestamps, sample active indicators, and optional related pulses for one pulse ID.",
			Store:       "postgresql",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"required": ["pulse_id"],
				"properties": {
					"pulse_id": { "type": "string" },
					"include_related": { "type": "boolean" },
					"max_indicators": { "type": "integer", "minimum": 1, "maximum": 15 }
				}
			}`),
		},
		{
			Name:        ToolSearchIndicators,
			Description: "Look up an exact indicator value (IP, domain, URL, hash, CVE) across stored pulses.",
			Store:       "postgresql",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"required": ["value"],
				"properties": {
					"value": { "type": "string" },
					"limit": { "type": "integer", "minimum": 1, "maximum": 5 }
				}
			}`),
		},
		{
			Name:        ToolCountPulses,
			Description: "Return an exact PostgreSQL pulse count matching structured filters (country, industry, malware, CVE, ATT&CK ID, keyword, modified or collected_at dates).",
			Store:       "postgresql",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"properties": {
					"q": { "type": "string" },
					"tag": { "type": "string" },
					"country": { "type": "string" },
					"industry": { "type": "string" },
					"malware": { "type": "string" },
					"has_malware": { "type": "boolean" },
					"cve": { "type": "string" },
					"attack_id": { "type": "string" },
					"author": { "type": "string" },
					"indicator_type": { "type": "string" },
					"modified_from": { "type": "string" },
					"modified_to": { "type": "string" },
					"collected_from": { "type": "string" },
					"collected_to": { "type": "string" }
				}
			}`),
		},
		{
			Name:        ToolGetThreatStatistics,
			Description: "Retrieve global aggregate threat statistics from ClickHouse (no country/industry sub-filtering).",
			Store:       "clickhouse",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"required": ["metric"],
				"properties": {
					"metric": { "type": "string", "enum": ["pulses_over_time", "indicator_types", "top_malware", "top_countries", "top_industries"] },
					"days": { "type": "integer", "minimum": 0, "maximum": 365 },
					"limit": { "type": "integer", "minimum": 1, "maximum": 25 }
				}
			}`),
		},
		{
			Name:        ToolGetCollectionStatus,
			Description: "Return current automatic AlienVault OTX collector synchronization status, last success time, error, and pulse counts.",
			Store:       "postgresql",
			Parameters: json.RawMessage(`{
				"type": "object",
				"additionalProperties": false,
				"properties": {}
			}`),
		},
	}
}

// ToolExecutor enforces per-request step limits, tool-call caps, duplicate-call breaking,
// per-tool timeouts, and trace logging.
type ToolExecutor struct {
	registry   *ThreatScopeToolRegistry
	maxSteps   int
	maxCalls   int
	callsUsed  int
	seenHashes map[string]struct{}
	traceCalls []models.AIAskTraceToolCall
}

// NewToolExecutor creates a fresh request-scoped bounded executor.
func NewToolExecutor(registry *ThreatScopeToolRegistry) *ToolExecutor {
	return &ToolExecutor{
		registry:   registry,
		maxSteps:   MaxToolSteps,
		maxCalls:   MaxToolCalls,
		seenHashes: make(map[string]struct{}, MaxToolCalls),
		traceCalls: make([]models.AIAskTraceToolCall, 0, MaxToolCalls),
	}
}

// TraceCalls returns a copy of all recorded tool call trace entries.
func (e *ToolExecutor) TraceCalls() []models.AIAskTraceToolCall {
	out := make([]models.AIAskTraceToolCall, len(e.traceCalls))
	copy(out, e.traceCalls)
	return out
}

// Execute validates and runs one read-only tool call within step, count, dedup, and timeout caps.
func (e *ToolExecutor) Execute(ctx context.Context, step int, toolName string, rawArgs json.RawMessage) ToolExecutionOutcome {
	name := strings.TrimSpace(toolName)
	started := time.Now()
	if e == nil || e.registry == nil {
		return ToolExecutionOutcome{ToolName: name, Error: "tool registry not configured", Retryable: false}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	record := models.AIAskTraceToolCall{
		Step:     step,
		ToolName: name,
	}
	if len(rawArgs) > MaxToolArgsBytes {
		return e.block(record, started, "tool arguments exceeded maximum byte limit")
	}
	if step > e.maxSteps {
		return e.block(record, started, fmt.Sprintf("exceeded max reasoning steps (%d)", e.maxSteps))
	}
	if e.callsUsed >= e.maxCalls {
		return e.block(record, started, fmt.Sprintf("exceeded max tool calls (%d)", e.maxCalls))
	}

	argsBytes := bytes.TrimSpace(rawArgs)
	if len(argsBytes) == 0 {
		argsBytes = []byte("{}")
	}

	// Canonicalize args for duplicate-call loop breaking and trace display.
	var argsMap map[string]any
	if err := decodeStrictToolJSON(argsBytes, &argsMap); err != nil {
		return e.block(record, started, fmt.Sprintf("invalid JSON arguments: %v", err))
	}
	if argsMap == nil {
		argsMap = map[string]any{}
	}
	record.Arguments = argsMap
	canonicalArgs, _ := json.Marshal(argsMap)
	if suspiciousSQLRe.Match(canonicalArgs) {
		return e.block(record, started, "rejected suspicious SQL-like input in tool arguments")
	}

	sum := sha256.Sum256(append([]byte(name+"\x00"), canonicalArgs...))
	callHash := hex.EncodeToString(sum[:])
	if _, dup := e.seenHashes[callHash]; dup {
		return e.block(record, started, "duplicate tool call blocked")
	}

	e.seenHashes[callHash] = struct{}{}
	e.callsUsed++

	toolCtx, cancel := context.WithTimeout(ctx, e.registry.timeout)
	defer cancel()

	var outcome ToolExecutionOutcome
	switch name {
	case ToolSearchPulses:
		outcome = e.registry.execSearchPulses(toolCtx, argsBytes)
	case ToolGetPulseDetails:
		outcome = e.registry.execGetPulseDetails(toolCtx, argsBytes)
	case ToolSearchIndicators:
		outcome = e.registry.execSearchIndicators(toolCtx, argsBytes)
	case ToolCountPulses:
		outcome = e.registry.execCountPulses(toolCtx, argsBytes)
	case ToolGetThreatStatistics:
		outcome = e.registry.execGetThreatStatistics(toolCtx, argsBytes)
	case ToolGetCollectionStatus:
		outcome = e.registry.execGetCollectionStatus(toolCtx, argsBytes)
	default:
		outcome = ToolExecutionOutcome{
			ToolName:      name,
			Error:         fmt.Sprintf("unknown or disallowed tool %q", name),
			BlockedReason: "tool_not_allowlisted",
			Retryable:     false,
		}
	}

	outcome.ToolName = name
	outcome.DurationMs = time.Since(started).Milliseconds()
	if outcome.Error != "" && outcome.JSON == "" {
		b, _ := json.Marshal(map[string]any{
			"error":     outcome.Error,
			"retryable": outcome.Retryable,
		})
		outcome.JSON = string(b)
		outcome.ResultBytes = len(b)
	}
	if outcome.Payload != nil && outcome.JSON == "" {
		b, err := json.Marshal(outcome.Payload)
		if err != nil {
			outcome.Error = "failed to serialize tool result"
			b = []byte(`{"error":"failed to serialize tool result","retryable":false}`)
		}
		if len(b) > MaxToolResultBytes {
			preview := string(b[:MaxToolResultBytes-256])
			b, _ = json.Marshal(map[string]any{
				"truncated":  true,
				"max_bytes":  MaxToolResultBytes,
				"note":       "tool result exceeded byte limit and was truncated cleanly",
				"preview":    preview,
			})
		}
		outcome.JSON = string(b)
		outcome.ResultBytes = len(b)
	}

	record.SourceStore = outcome.SourceStore
	record.DurationMs = outcome.DurationMs
	record.ResultBytes = outcome.ResultBytes
	record.Error = outcome.Error
	record.BlockedReason = outcome.BlockedReason
	e.traceCalls = append(e.traceCalls, record)
	return outcome
}

func (e *ToolExecutor) block(record models.AIAskTraceToolCall, started time.Time, reason string) ToolExecutionOutcome {
	record.DurationMs = time.Since(started).Milliseconds()
	record.Error = reason
	record.BlockedReason = reason
	e.traceCalls = append(e.traceCalls, record)
	b, _ := json.Marshal(map[string]any{"error": reason, "retryable": false})
	return ToolExecutionOutcome{
		ToolName:      record.ToolName,
		Error:         reason,
		BlockedReason: reason,
		Retryable:     false,
		JSON:          string(b),
		DurationMs:    record.DurationMs,
		ResultBytes:   len(b),
	}
}

func decodeStrictToolJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("expected a single JSON object")
	}
	return nil
}

type searchPulsesArgs struct {
	Query        string `json:"query"`
	Country      string `json:"country"`
	Industry     string `json:"industry"`
	Malware      string `json:"malware"`
	ModifiedFrom string `json:"modified_from"`
	ModifiedTo   string `json:"modified_to"`
	SortBy       string `json:"sort_by"`
	Limit        int    `json:"limit"`
}

func (r *ThreatScopeToolRegistry) execSearchPulses(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args searchPulsesArgs
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: fmt.Sprintf("invalid search_pulses arguments: %v", err)}
	}
	if utf8.RuneCountInString(args.Query) > 200 {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: "query must be at most 200 characters"}
	}
	if args.SortBy != "" && args.SortBy != "relevance" && args.SortBy != "recent" {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: "sort_by must be '', 'relevance', or 'recent'"}
	}
	tFrom, tTo, err := parseOptionalDatePair(args.ModifiedFrom, args.ModifiedTo)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: err.Error()}
	}
	limit := args.Limit
	if limit <= 0 || limit > maxToolListItems {
		limit = 3
	}

	// If malware filter is explicitly requested and queryService is wired, use PostgreSQL directly for exact filtering.
	if strings.TrimSpace(args.Malware) != "" && r.queries != nil {
		page, err := r.queries.ListPulses(ctx, models.PulseFilterParams{
			Search:       strings.TrimSpace(args.Query),
			Country:      strings.TrimSpace(args.Country),
			Industry:     strings.TrimSpace(args.Industry),
			Malware:      strings.TrimSpace(args.Malware),
			ModifiedFrom: tFrom,
			ModifiedTo:   tTo,
		}, limit, 0)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
		}
		return ToolExecutionOutcome{
			SourceStore: "postgresql",
			Payload: map[string]any{
				"total":   page.Total,
				"results": compactPulseRecords(page.Results),
			},
		}
	}

	if r.retrieval == nil {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: "retrieval service unavailable"}
	}
	res, err := r.retrieval.RetrievePulses(ctx, clients.RetrievalQueryRequest{
		Query:        strings.TrimSpace(args.Query),
		Country:      strings.TrimSpace(args.Country),
		Industry:     strings.TrimSpace(args.Industry),
		ModifiedFrom: strings.TrimSpace(args.ModifiedFrom),
		ModifiedTo:   strings.TrimSpace(args.ModifiedTo),
		SortBy:       strings.TrimSpace(args.SortBy),
	})
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "rust_retrieval", Error: safeToolDBError(err)}
	}
	if len(res) > limit {
		res = res[:limit]
	}
	return ToolExecutionOutcome{
		SourceStore: "rust_retrieval",
		Payload: map[string]any{
			"total":   len(res),
			"results": res,
		},
	}
}

type getPulseDetailsArgs struct {
	PulseID        string `json:"pulse_id"`
	IncludeRelated bool   `json:"include_related"`
	MaxIndicators  int    `json:"max_indicators"`
}

func (r *ThreatScopeToolRegistry) execGetPulseDetails(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args getPulseDetailsArgs
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: fmt.Sprintf("invalid get_pulse_details arguments: %v", err)}
	}
	id := strings.TrimSpace(args.PulseID)
	if !validPulseIDRe.MatchString(id) {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "invalid pulse_id format"}
	}
	if r.queries == nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "database query service unavailable"}
	}
	maxInd := args.MaxIndicators
	if maxInd <= 0 || maxInd > maxToolIOCItems {
		maxInd = 10
	}

	pulse, err := r.queries.GetPulse(ctx, id)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
	}
	indPage, err := r.queries.ListPulseIndicators(ctx, id, maxInd, 0)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
	}

	payload := map[string]any{
		"pulse": map[string]any{
			"id":                 pulse.ID,
			"name":               pulse.Name,
			"description":        truncateRunes(pulse.Description, 900),
			"author_name":        pulse.AuthorName,
			"tlp":                pulse.TLP,
			"adversary":          pulse.Adversary,
			"created":            pulse.Created,
			"modified":           pulse.Modified,
			"collected_at":       pulse.CollectedAt,
			"indicator_count":    pulse.IndicatorCount,
			"tags":               pulse.Tags,
			"targeted_countries": pulse.TargetedCountries,
			"industries":         pulse.Industries,
			"malware_families":   pulse.MalwareFamilies,
			"attack_details":     models.BuildPulseAttackDetails(pulse.AttackIDs),
		},
		"sample_indicators": indPage.Results,
		"total_indicators":  indPage.Total,
	}

	if args.IncludeRelated {
		if rel, relErr := r.queries.GetRelatedPulses(ctx, id, maxToolRelatedItems); relErr == nil {
			payload["related_pulses"] = rel.Results
		}
	}
	return ToolExecutionOutcome{SourceStore: "postgresql", Payload: payload}
}

type searchIndicatorsArgs struct {
	Value string `json:"value"`
	Limit int    `json:"limit"`
}

func (r *ThreatScopeToolRegistry) execSearchIndicators(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args searchIndicatorsArgs
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: fmt.Sprintf("invalid search_indicators arguments: %v", err)}
	}
	val := strings.TrimSpace(args.Value)
	if val == "" || utf8.RuneCountInString(val) > 256 {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "value must be 1..256 characters"}
	}
	if r.queries == nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "database query service unavailable"}
	}
	limit := args.Limit
	if limit <= 0 || limit > maxToolListItems {
		limit = maxToolListItems
	}

	lookup, err := r.queries.LookupIndicator(ctx, val, limit, 0)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
	}
	return ToolExecutionOutcome{SourceStore: "postgresql", Payload: lookup}
}

type countPulsesArgs struct {
	Q             string `json:"q"`
	Tag           string `json:"tag"`
	Country       string `json:"country"`
	Industry      string `json:"industry"`
	Malware       string `json:"malware"`
	HasMalware    bool   `json:"has_malware"`
	CVE           string `json:"cve"`
	AttackID      string `json:"attack_id"`
	Author        string `json:"author"`
	IndicatorType string `json:"indicator_type"`
	ModifiedFrom  string `json:"modified_from"`
	ModifiedTo    string `json:"modified_to"`
	CollectedFrom string `json:"collected_from"`
	CollectedTo   string `json:"collected_to"`
}

func (r *ThreatScopeToolRegistry) execCountPulses(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args countPulsesArgs
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: fmt.Sprintf("invalid count_pulses arguments: %v", err)}
	}
	if utf8.RuneCountInString(args.Q) > 120 || utf8.RuneCountInString(args.Country) > 80 || utf8.RuneCountInString(args.Industry) > 80 || utf8.RuneCountInString(args.Malware) > 80 {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "filter string exceeds allowed length"}
	}
	if cve := strings.TrimSpace(args.CVE); cve != "" && !validToolCVERe.MatchString(cve) {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "invalid CVE format (expected CVE-YYYY-NNNN)"}
	}
	if atk := strings.TrimSpace(args.AttackID); atk != "" && !validToolAttackIDRe.MatchString(atk) {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "invalid ATT&CK ID format (expected T#### or T####.###)"}
	}
	modFrom, modTo, err := parseOptionalDatePair(args.ModifiedFrom, args.ModifiedTo)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "invalid modified date range: " + err.Error()}
	}
	colFrom, colTo, err := parseOptionalDatePair(args.CollectedFrom, args.CollectedTo)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "invalid collected date range: " + err.Error()}
	}
	if r.queries == nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "database query service unavailable"}
	}

	filters := models.PulseFilterParams{
		Search:        strings.TrimSpace(args.Q),
		Tag:           strings.TrimSpace(args.Tag),
		Country:       strings.TrimSpace(args.Country),
		Industry:      strings.TrimSpace(args.Industry),
		Malware:       strings.TrimSpace(args.Malware),
		HasMalware:    args.HasMalware,
		CVE:           strings.TrimSpace(args.CVE),
		AttackID:      strings.TrimSpace(args.AttackID),
		Author:        strings.TrimSpace(args.Author),
		IndicatorType: strings.TrimSpace(args.IndicatorType),
		ModifiedFrom:  modFrom,
		ModifiedTo:    modTo,
		CollectedFrom: colFrom,
		CollectedTo:   colTo,
	}

	var total int
	if counter, ok := r.queries.(repository.PulseCounter); ok {
		total, err = counter.CountPulses(ctx, filters)
	} else {
		var page models.PaginatedPulses
		page, err = r.queries.ListPulses(ctx, filters, 1, 0)
		total = page.Total
	}
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
	}
	return ToolExecutionOutcome{
		SourceStore: "postgresql",
		Payload: map[string]any{
			"count":           total,
			"applied_filters": args,
		},
	}
}

type getThreatStatsArgs struct {
	Metric string `json:"metric"`
	Days   int    `json:"days"`
	Limit  int    `json:"limit"`
}

func (r *ThreatScopeToolRegistry) execGetThreatStatistics(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args getThreatStatsArgs
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "clickhouse", Error: fmt.Sprintf("invalid get_threat_statistics arguments: %v", err)}
	}
	if r.analytics == nil {
		return ToolExecutionOutcome{SourceStore: "clickhouse", Error: "ClickHouse analytics service unavailable"}
	}
	if args.Days < 0 || args.Days > MaxAnalyticsDays {
		return ToolExecutionOutcome{SourceStore: "clickhouse", Error: fmt.Sprintf("days must be between 0 and %d", MaxAnalyticsDays)}
	}
	limit := args.Limit
	if limit <= 0 {
		limit = DefaultAnalyticsTopLimit
	}
	if limit > 25 {
		limit = 25
	}

	switch strings.ToLower(strings.TrimSpace(args.Metric)) {
	case "pulses_over_time":
		pts, err := r.analytics.PulsesOverTime(ctx, args.Days)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "clickhouse", Error: safeToolDBError(err)}
		}
		var total int64
		for _, pt := range pts {
			total += pt.Count
		}
		return ToolExecutionOutcome{SourceStore: "clickhouse", Payload: map[string]any{"metric": "pulses_over_time", "days": args.Days, "total": total, "buckets": len(pts)}}
	case "indicator_types":
		items, err := r.analytics.IndicatorTypes(ctx, args.Days, limit)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "clickhouse", Error: safeToolDBError(err)}
		}
		return ToolExecutionOutcome{SourceStore: "clickhouse", Payload: map[string]any{"metric": "indicator_types", "days": args.Days, "items": items}}
	case "top_malware":
		items, err := r.analytics.TopMalwareFamilies(ctx, args.Days, limit)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "clickhouse", Error: safeToolDBError(err)}
		}
		return ToolExecutionOutcome{SourceStore: "clickhouse", Payload: map[string]any{"metric": "top_malware", "days": args.Days, "items": items}}
	case "top_countries":
		items, err := r.analytics.TopCountries(ctx, args.Days, limit)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "clickhouse", Error: safeToolDBError(err)}
		}
		return ToolExecutionOutcome{SourceStore: "clickhouse", Payload: map[string]any{"metric": "top_countries", "days": args.Days, "items": items}}
	case "top_industries":
		items, err := r.analytics.TopIndustries(ctx, args.Days, limit)
		if err != nil {
			return ToolExecutionOutcome{SourceStore: "clickhouse", Error: safeToolDBError(err)}
		}
		return ToolExecutionOutcome{SourceStore: "clickhouse", Payload: map[string]any{"metric": "top_industries", "days": args.Days, "items": items}}
	default:
		return ToolExecutionOutcome{SourceStore: "clickhouse", Error: fmt.Sprintf("unsupported metric %q", args.Metric)}
	}
}

func (r *ThreatScopeToolRegistry) execGetCollectionStatus(ctx context.Context, rawArgs []byte) ToolExecutionOutcome {
	var args struct{}
	if err := decodeStrictToolJSON(rawArgs, &args); err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: fmt.Sprintf("invalid get_collection_status arguments: %v", err)}
	}
	if r.collection == nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: "collection status service unavailable"}
	}
	status, err := r.collection.GetCollectionStatus(ctx)
	if err != nil {
		return ToolExecutionOutcome{SourceStore: "postgresql", Error: safeToolDBError(err)}
	}
	return ToolExecutionOutcome{SourceStore: "postgresql", Payload: status}
}

func parseOptionalDatePair(rawFrom, rawTo string) (*time.Time, *time.Time, error) {
	from, err := parseToolTimestamp(rawFrom, false)
	if err != nil {
		return nil, nil, err
	}
	to, err := parseToolTimestamp(rawTo, true)
	if err != nil {
		return nil, nil, err
	}
	if from != nil && to != nil && from.After(*to) {
		return nil, nil, errors.New("start date must be <= end date")
	}
	return from, to, nil
}

func parseToolTimestamp(raw string, endOfDay bool) (*time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if validYYYYMMDDRe.MatchString(s) {
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return nil, fmt.Errorf("invalid date %q", raw)
		}
		utc := t.UTC()
		if endOfDay {
			utc = utc.Add(24*time.Hour - time.Microsecond)
		}
		return &utc, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		utc := t.UTC()
		return &utc, nil
	}
	return nil, fmt.Errorf("invalid date %q (expected YYYY-MM-DD or RFC3339)", raw)
}

func compactPulseRecords(items []models.PulseRecord) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, p := range items {
		out = append(out, map[string]any{
			"id":                 p.ID,
			"name":               p.Name,
			"modified":           p.Modified,
			"collected_at":       p.CollectedAt,
			"targeted_countries": p.TargetedCountries,
			"industries":         p.Industries,
			"malware_families":   p.MalwareFamilies,
			"indicator_count":    p.IndicatorCount,
		})
	}
	return out
}

func safeToolDBError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "tool query timed out"
	}
	if errors.Is(err, repository.ErrNotFound) {
		return "requested record not found"
	}
	if errors.Is(err, ErrInvalidInput) {
		return err.Error()
	}
	return "database or service query failed"
}
