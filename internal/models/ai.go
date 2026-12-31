package models

// AISearchFiltersRequest asks an AI provider to map a natural-language question to ThreatScope pulse filters.
type AISearchFiltersRequest struct {
	Question string `json:"question"`
	Provider string `json:"provider,omitempty"`
}

// AIFilterDraft mirrors the editable ThreatScope pulse filter controls.
type AIFilterDraft struct {
	Search        string `json:"q"`
	Tag           string `json:"tag"`
	Country       string `json:"country"`
	Industry      string `json:"industry"`
	IndicatorType string `json:"indicator_type"`
	ModifiedFrom  string `json:"modified_from"`
	ModifiedTo    string `json:"modified_to"`
}

// AISearchFiltersResponse holds server-validated filter suggestions and any unapplied parts.
type AISearchFiltersResponse struct {
	Filters     AIFilterDraft `json:"filters"`
	Unapplied   []string      `json:"unapplied"`
	Notes       string        `json:"notes"`
	Provider    string        `json:"provider"`
	Model       string        `json:"model"`
	AIGenerated bool          `json:"ai_generated"`
}

// AIExplainPulseRequest asks an AI provider to summarize a pulse and suggest defensive checks.
type AIExplainPulseRequest struct {
	PulseID  string `json:"pulse_id"`
	Provider string `json:"provider,omitempty"`
}

// AIExplainPulseResponse contains a bounded, plain-text AI explanation of a single pulse.
type AIExplainPulseResponse struct {
	PulseID         string   `json:"pulse_id"`
	Summary         string   `json:"summary"`
	KeyThemes       []string `json:"key_themes"`
	SuggestedChecks []string `json:"suggested_checks"`
	Caveats         []string `json:"caveats"`
	IndicatorsSent  int      `json:"indicators_sent"`
	TotalIndicators int      `json:"total_indicators"`
	Truncated       bool     `json:"truncated"`
	Provider        string   `json:"provider"`
	Model           string   `json:"model"`
	AIGenerated     bool     `json:"ai_generated"`
}

// AIProviderOption describes non-sensitive metadata for an enabled Ask ThreatScope provider.
type AIProviderOption struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Model      string `json:"model"`
	Cloud      bool   `json:"cloud"`
	Configured bool   `json:"configured"`
}

// AIStatusResponse describes server-side AI providers, Rust retrieval availability, and busy state.
type AIStatusResponse struct {
	Configured          bool               `json:"configured"`
	RetrievalConfigured bool               `json:"retrieval_configured"`
	Busy                bool               `json:"busy"`
	Model               string             `json:"model"`
	DefaultProvider     string             `json:"default_provider"`
	Providers           []AIProviderOption `json:"providers"`
	TimeoutSeconds      int                `json:"timeout_seconds"`
	KeepAlive           string             `json:"keep_alive"`
	NumCtx              int                `json:"num_ctx"`
}

// AIAskRequest sends a natural-language threat question and optional metadata filters to Ask ThreatScope.
type AIAskRequest struct {
	Question     string `json:"question"`
	Provider     string `json:"provider,omitempty"`
	Country      string `json:"country"`
	Industry     string `json:"industry"`
	ModifiedFrom string `json:"modified_from"`
	ModifiedTo   string `json:"modified_to"`
	IncludeTrace bool   `json:"include_trace,omitempty"`
}

// AIAskSource identifies one retrieved ThreatScope pulse sent as numbered ground-truth context.
type AIAskSource struct {
	SourceNumber int      `json:"source_number"`
	PulseID      string   `json:"pulse_id"`
	Name         string   `json:"name"`
	Modified     string   `json:"modified"`
	Snippet      string   `json:"snippet"`
	MatchedOn    []string `json:"matched_on"`
	Cited        bool     `json:"cited"`
}

// AIAskResponse contains an AI answer grounded in live ClickHouse analytics, retrieved ThreatScope pulses, or explicit guidance.
type AIAskResponse struct {
	Answer            string          `json:"answer"`
	Path              string          `json:"path,omitempty"` // "analytics", "retrieval", "mixed", or "no_results"
	AnalyticsMetric   string          `json:"analytics_metric,omitempty"`
	AnalyticsDays     int             `json:"analytics_days,omitempty"`
	AnalyticsTotal    int64           `json:"analytics_total,omitempty"`
	AnalyticsItems    []CategoryCount `json:"analytics_items,omitempty"`
	Sources           []AIAskSource   `json:"sources"`
	CitedSources      []int           `json:"cited_sources"`
	RejectedCitations []int           `json:"rejected_citations"`
	Caveats           []string        `json:"caveats"`
	NoResults         bool            `json:"no_results"`
	Provider          string          `json:"provider"`
	Model             string          `json:"model"`
	AIGenerated       bool            `json:"ai_generated"`
	TraceID           string          `json:"trace_id,omitempty"`
	Trace             *AIAskTrace     `json:"trace,omitempty"`
}

// AIAskTraceToolCall records one validated read-only tool invocation during hybrid execution.
type AIAskTraceToolCall struct {
	Step          int    `json:"step"`
	ToolName      string `json:"tool_name"`
	Arguments     any    `json:"arguments,omitempty"`
	SourceStore   string `json:"source_store"` // "postgresql", "clickhouse", "rust_retrieval"
	DurationMs    int64  `json:"duration_ms"`
	ResultBytes   int    `json:"result_bytes,omitempty"`
	Error         string `json:"error,omitempty"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}

// AIAskTrace exposes request-scoped execution details when include_trace=true.
type AIAskTrace struct {
	Request        AIAskTraceRequest         `json:"request"`
	Classification *AIAskTraceClassification `json:"classification,omitempty"`
	Retrieval      *AIAskTraceRetrieval      `json:"retrieval,omitempty"`
	Analytics      *AIAskTraceAnalytics      `json:"analytics,omitempty"`
	ToolCalls      []AIAskTraceToolCall      `json:"tool_calls,omitempty"`
	LLMCallCount   int                       `json:"llm_call_count"`
	LLMCalls       []AIAskTraceLLMCall       `json:"llm_calls"`
	Timings        AIAskTraceTimings         `json:"timings"`
	Final          AIAskTraceFinal           `json:"final"`
}

// AIAskTraceTimings separates external API/DB wait times from local Go request processing.
type AIAskTraceTimings struct {
	GoRequestProcessingMs int64 `json:"go_request_processing_ms"`
	ClassificationMs      int64 `json:"classification_ms"`
	RetrievalMs           int64 `json:"retrieval_ms,omitempty"`
	ClickHouseQueryMs     int64 `json:"clickhouse_query_ms,omitempty"`
	PromptConstructionMs  int64 `json:"prompt_construction_ms,omitempty"`
	ExternalLLMAPIWaitMs  int64 `json:"external_llm_api_wait_ms"`
	RetryBackoffWaitMs    int64 `json:"retry_backoff_wait_ms,omitempty"`
	ParseAndValidationMs  int64 `json:"parse_and_validation_ms"`
	TotalDurationMs       int64 `json:"total_duration_ms"`
}

// AIAskTraceRequest captures sanitized request inputs and total elapsed time.
type AIAskTraceRequest struct {
	Question        string `json:"question"`
	Timestamp       string `json:"timestamp"`
	Provider        string `json:"provider"`
	Model           string `json:"model"`
	Country         string `json:"country,omitempty"`
	Industry        string `json:"industry,omitempty"`
	ModifiedFrom    string `json:"modified_from,omitempty"`
	ModifiedTo      string `json:"modified_to,omitempty"`
	TotalDurationMs int64  `json:"total_duration_ms"`
}

// AIAskTraceClassification records how the question was classified before retrieval/analytics.
type AIAskTraceClassification struct {
	SelectedPath         string `json:"selected_path"`
	ClassificationSource string `json:"classification_source"` // "deterministic" or "llm_fallback"
	Intent               string `json:"intent"`
	Metric               string `json:"metric,omitempty"`
	Days                 int    `json:"days"`
	Limit                int    `json:"limit"`
	ExtractedCountry     string `json:"extracted_country,omitempty"`
	ExtractedIndustry    string `json:"extracted_industry,omitempty"`
	MixedReason          string `json:"mixed_reason,omitempty"`
	OverriddenByGuard    bool   `json:"overridden_by_guard"`
	DurationMs           int64  `json:"duration_ms"`
}

// AIAskTraceRetrievalHit records one pulse returned by Rust retrieval before prompt assembly.
type AIAskTraceRetrievalHit struct {
	PulseID           string   `json:"pulse_id"`
	Name              string   `json:"name"`
	Modified          string   `json:"modified"`
	Score             float64  `json:"score"`
	MatchedOn         []string `json:"matched_on"`
	Tags              []string `json:"tags"`
	TargetedCountries []string `json:"targeted_countries"`
	Industries        []string `json:"industries"`
	Snippet           string   `json:"snippet"`
}

// AIAskTraceRetrieval records Rust BM25/IOC search parameters, timing, and hits.
type AIAskTraceRetrieval struct {
	ServiceURL      string                   `json:"service_url,omitempty"`
	Query           string                   `json:"query"`
	Country         string                   `json:"country,omitempty"`
	Industry        string                   `json:"industry,omitempty"`
	ModifiedFrom    string                   `json:"modified_from,omitempty"`
	ModifiedTo      string                   `json:"modified_to,omitempty"`
	DurationMs      int64                    `json:"duration_ms"`
	TotalCandidates int                      `json:"total_candidates"`
	ResultCount     int                      `json:"result_count"`
	Hits            []AIAskTraceRetrievalHit `json:"hits"`
}

// AIAskTraceAnalytics records ClickHouse query parameters, timing, and fallback status.
type AIAskTraceAnalytics struct {
	QueryMethod               string          `json:"query_method"`
	Metric                    string          `json:"metric"`
	Days                      int             `json:"days"`
	Window                    string          `json:"window"`
	TotalResult               int64           `json:"total_result"`
	Items                     []CategoryCount `json:"items"`
	DurationMs                int64           `json:"duration_ms"`
	DeterministicFallbackUsed bool            `json:"deterministic_fallback_used"`
}

// AIAskTraceTokenUsage mirrors optional token metrics returned by the AI provider.
type AIAskTraceTokenUsage struct {
	PromptTokens     int  `json:"prompt_tokens,omitempty"`
	CompletionTokens int  `json:"completion_tokens,omitempty"`
	TotalTokens      int  `json:"total_tokens,omitempty"`
	Available        bool `json:"available"`
}

// AIAskTraceLLMCall records exact inputs, raw/parsed outputs, and validation checks for one LLM call.
type AIAskTraceLLMCall struct {
	Operation         string               `json:"operation"` // "classification", "answer_generation", or "analytics_phrasing"
	Provider          string               `json:"provider"`
	Model             string               `json:"model"`
	SystemPrompt      string               `json:"system_prompt"`
	UserPrompt        string               `json:"user_prompt"`
	ContextPayload    string               `json:"context_payload,omitempty"`
	DurationMs        int64                `json:"duration_ms"`
	APIDurationMs     int64                `json:"api_duration_ms"`
	RetryCount        int                  `json:"retry_count,omitempty"`
	RetryWaitMs       int64                `json:"retry_wait_ms,omitempty"`
	ParseValidationMs int64                `json:"parse_validation_ms,omitempty"`
	TokenUsage        AIAskTraceTokenUsage `json:"token_usage"`
	RawResponse       string               `json:"raw_response"`
	ParsedResponse    any                  `json:"parsed_response,omitempty"`
	ReturnedCitations []int                `json:"returned_citations,omitempty"`
	ValidationResult  string               `json:"validation_result"`
	SanitizationNotes []string             `json:"sanitization_notes,omitempty"`
}

// AIAskTraceFinal summarizes the post-processed Ask response and citation provenance.
type AIAskTraceFinal struct {
	FinalAnswer       string   `json:"final_answer"`
	SourcesUsed       []string `json:"sources_used"`
	SourcesCited      []int    `json:"sources_cited"`
	RejectedCitations []int    `json:"rejected_citations"`
	Caveats           []string `json:"caveats"`
	AIGenerated       bool     `json:"ai_generated"`
	TotalDurationMs   int64    `json:"total_duration_ms"`
}
