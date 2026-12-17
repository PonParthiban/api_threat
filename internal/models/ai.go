package models

// AISearchFiltersRequest asks Ollama to map a natural-language question to ThreatScope pulse filters.
type AISearchFiltersRequest struct {
	Question string `json:"question"`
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
	Model       string        `json:"model"`
	AIGenerated bool          `json:"ai_generated"`
}

// AIExplainPulseRequest asks Ollama to summarize a pulse and suggest defensive checks.
type AIExplainPulseRequest struct {
	PulseID string `json:"pulse_id"`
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
	Model           string   `json:"model"`
	AIGenerated     bool     `json:"ai_generated"`
}

// AIStatusResponse describes server-side Ollama and Rust retrieval configuration and busy state.
type AIStatusResponse struct {
	Configured          bool   `json:"configured"`
	RetrievalConfigured bool   `json:"retrieval_configured"`
	Busy                bool   `json:"busy"`
	Model               string `json:"model"`
	TimeoutSeconds      int    `json:"timeout_seconds"`
	KeepAlive           string `json:"keep_alive"`
	NumCtx              int    `json:"num_ctx"`
}

// AIAskRequest sends a natural-language threat question and optional metadata filters to Ask ThreatScope.
type AIAskRequest struct {
	Question     string `json:"question"`
	Country      string `json:"country"`
	Industry     string `json:"industry"`
	ModifiedFrom string `json:"modified_from"`
	ModifiedTo   string `json:"modified_to"`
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

// AIAskResponse contains an Ollama answer grounded only in retrieved numbered ThreatScope sources.
type AIAskResponse struct {
	Answer            string        `json:"answer"`
	Sources           []AIAskSource `json:"sources"`
	CitedSources      []int         `json:"cited_sources"`
	RejectedCitations []int         `json:"rejected_citations"`
	Caveats           []string      `json:"caveats"`
	NoResults         bool          `json:"no_results"`
	Model             string        `json:"model"`
	AIGenerated       bool          `json:"ai_generated"`
}
