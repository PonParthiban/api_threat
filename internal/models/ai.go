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

// AIStatusResponse describes server-side Ollama configuration and current busy state.
type AIStatusResponse struct {
	Configured     bool   `json:"configured"`
	Busy           bool   `json:"busy"`
	Model          string `json:"model"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	KeepAlive      string `json:"keep_alive"`
	NumCtx         int    `json:"num_ctx"`
}
