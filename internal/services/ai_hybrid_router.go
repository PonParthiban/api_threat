package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"alienvault-collector/internal/models"
)

var (
	collectionStatusCueRe = regexp.MustCompile(`(?i)\b(?:collection\s+status|sync\s+status|synchronization\s+status|last\s+(?:successful\s+)?sync|collector\s+status|when\s+did\s+(?:the\s+)?collector|is\s+(?:the\s+)?collector\s+running)\b`)
	exactIOCLookupLeadRe  = regexp.MustCompile(`(?i)\b(?:search\s+(?:for\s+)?(?:ioc|indicator)|look\s*up\s+(?:ioc|indicator)?|find\s+(?:ioc|indicator))\b`)
	dbCountTotalCueRe     = regexp.MustCompile(`(?i)\b(?:in\s+the\s+database|total\s+(?:number\s+of\s+)?(?:pulses|threats)|how\s+many\s+(?:pulses|threats)(?:\s+(?:are|do\s+we\s+have))?(?:\s+in\s+(?:the\s+)?database|\s+stored|\s+total)?\s*\??$)\b`)
	malwareKeywordCueRe   = regexp.MustCompile(`(?i)\b(?:malware|ransomware)\b`)
	rankingOrSeriesCueRe  = regexp.MustCompile(`(?i)\b(?:top|most\s+(?:common|frequent|targeted|active)|least\s+(?:common|frequent)|rank(?:s|ed|ing)?|breakdown|distribution|over\s+time|trends?)\b`)
)

// ToolActionEnvelope represents a provider-compatible structured JSON tool-call decision
// (used when models do not share identical native tool-call APIs, e.g. Ollama qwen3.5:4b).
type ToolActionEnvelope struct {
	Action    string          `json:"action"` // "call_tool" or "final_answer"
	Tool      string          `json:"tool,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Answer    string          `json:"answer,omitempty"`
}

// ParseToolActionEnvelope validates and parses a single-object JSON tool-call decision.
func ParseToolActionEnvelope(raw string) (ToolActionEnvelope, error) {
	var env ToolActionEnvelope
	if err := decodeStrictToolJSON([]byte(strings.TrimSpace(raw)), &env); err != nil {
		return ToolActionEnvelope{}, fmt.Errorf("invalid tool action JSON: %w", err)
	}
	env.Action = strings.ToLower(strings.TrimSpace(env.Action))
	env.Tool = strings.TrimSpace(env.Tool)
	switch env.Action {
	case "call_tool":
		if env.Tool == "" {
			return ToolActionEnvelope{}, fmt.Errorf("call_tool action requires a tool name")
		}
		if len(env.Arguments) == 0 {
			env.Arguments = json.RawMessage(`{}`)
		}
	case "final_answer":
		if strings.TrimSpace(env.Answer) == "" {
			return ToolActionEnvelope{}, fmt.Errorf("final_answer action requires non-empty answer")
		}
	default:
		return ToolActionEnvelope{}, fmt.Errorf("unsupported tool action %q", env.Action)
	}
	return env, nil
}

// CanonicalizeCountry extracts a canonical ThreatScope targeted_country name mentioned in text.
func extractCanonicalCountry(q string) string {
	lower := strings.ToLower(q)
	aliases := []struct {
		pattern string
		value   string
	}{
		{"united states of america", "United States of America"},
		{"united states", "United States of America"},
		{"usa", "United States of America"},
		{"united kingdom", "United Kingdom of Great Britain and Northern Ireland"},
		{"india", "India"},
		{"germany", "Germany"},
		{"france", "France"},
		{"china", "China"},
		{"russia", "Russian Federation"},
		{"japan", "Japan"},
		{"italy", "Italy"},
		{"spain", "Spain"},
		{"brazil", "Brazil"},
		{"canada", "Canada"},
		{"australia", "Australia"},
		{"israel", "Israel"},
		{"ukraine", "Ukraine"},
		{"iran", "Iran (Islamic Republic of)"},
		{"singapore", "Singapore"},
		{"indonesia", "Indonesia"},
		{"romania", "Romania"},
		{"united arab emirates", "United Arab Emirates"},
		{"uae", "United Arab Emirates"},
	}
	for _, a := range aliases {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(a.pattern) + `\b`)
		if re.MatchString(lower) {
			return a.value
		}
	}
	// Word-boundary check for "us" / "uk" only when preceded by targeting/in/from/for/against.
	if regexp.MustCompile(`\b(?:in|from|for|targeting|against|affecting)\s+(?:the\s+)?us\b`).MatchString(lower) {
		return "United States of America"
	}
	if regexp.MustCompile(`\b(?:in|from|for|targeting|against|affecting)\s+(?:the\s+)?uk\b`).MatchString(lower) {
		return "United Kingdom of Great Britain and Northern Ireland"
	}
	return ""
}

func extractCanonicalIndustry(q string) string {
	lower := strings.ToLower(q)
	aliases := []struct {
		re    *regexp.Regexp
		value string
	}{
		{regexp.MustCompile(`\b(?:finance|financial|banking|banks?)\b`), "Finance"},
		{regexp.MustCompile(`\b(?:healthcare|health\s+care|hospitals?|medical)\b`), "Healthcare"},
		{regexp.MustCompile(`\b(?:government|gov)\b`), "Government"},
		{regexp.MustCompile(`\b(?:energy|utilities|oil\s+and\s+gas)\b`), "Energy"},
		{regexp.MustCompile(`\b(?:retail|e-?commerce)\b`), "Retail"},
		{regexp.MustCompile(`\b(?:telecom(?:munications)?)\b`), "Telecommunications"},
		{regexp.MustCompile(`\b(?:technology|tech\s+(?:sector|industry))\b`), "Technology"},
		{regexp.MustCompile(`\b(?:education|universities|schools?)\b`), "Education"},
		{regexp.MustCompile(`\b(?:manufacturing)\b`), "Manufacturing"},
		{regexp.MustCompile(`\b(?:transportation|logistics)\b`), "Transportation"},
		{regexp.MustCompile(`\b(?:media)\b`), "Media"},
		{regexp.MustCompile(`\b(?:hospitality|hotels?)\b`), "Hospitality"},
	}
	for _, a := range aliases {
		if a.re.MatchString(lower) {
			return a.value
		}
	}
	return ""
}

func formatAttackIDsWithNames(ids []string, maxCount int) []string {
	if len(ids) == 0 || maxCount <= 0 {
		return nil
	}
	out := make([]string, 0, minInt(len(ids), maxCount))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		norm := models.NormalizeAttackID(raw)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		name, _ := models.LookupAttackMetadata(norm)
		if name != "" {
			out = append(out, fmt.Sprintf("%s (%s)", norm, name))
		} else {
			out = append(out, norm)
		}
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func formatISTPtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "not recorded"
	}
	return t.In(istLocation).Format("02 Jan 2006, 15:04 IST")
}

// tryHybridToolRoute executes high-confidence deterministic read-only tool routes directly
// (0 LLM calls, exact PostgreSQL/ClickHouse results). Returns handled=false when the query
// should continue through existing classification / Rust RAG retrieval.
func (s *OllamaAIService) tryHybridToolRoute(
	ctx context.Context,
	reg AIProviderRegistration,
	question string,
	req models.AIAskRequest,
	parsed ParsedAskQuery,
	exec *ToolExecutor,
) (models.AIAskResponse, bool) {
	if exec == nil || exec.registry == nil {
		return models.AIAskResponse{}, false
	}

	// 1. Collection / synchronization status -> get_collection_status
	if collectionStatusCueRe.MatchString(question) && exec.registry.collection != nil {
		out := exec.Execute(ctx, 1, ToolGetCollectionStatus, json.RawMessage(`{}`))
		if out.Error != "" {
			return buildToolErrorResponse(reg, "Unable to read collection status: "+out.Error), true
		}
		st, ok := out.Payload.(models.CollectionStatusResponse)
		if !ok {
			return buildToolErrorResponse(reg, "Collection status payload was invalid."), true
		}
		intervalMin := st.IntervalSeconds / 60
		var answer string
		switch {
		case st.Running:
			answer = fmt.Sprintf("Automatic OTX collection is currently running (every %d minutes). Last successful sync: %s.", intervalMin, formatISTPtr(st.LastSuccessfulSyncAt))
		case st.Status == "error":
			answer = fmt.Sprintf("Last OTX collection run failed (%s). Last successful sync: %s.", st.LastError, formatISTPtr(st.LastSuccessfulSyncAt))
		case !st.Enabled:
			answer = fmt.Sprintf("Automatic OTX collection is currently disabled. Last successful sync: %s.", formatISTPtr(st.LastSuccessfulSyncAt))
		default:
			answer = fmt.Sprintf("Automatic OTX collection is healthy (every %d minutes). Last successful sync: %s. Last run fetched %d pulses (%d inserted, %d updated, %d unchanged). Next run: %s.",
				intervalMin, formatISTPtr(st.LastSuccessfulSyncAt), st.PulsesFetched, st.PulsesInserted, st.PulsesUpdated, st.PulsesUnchanged, formatISTPtr(st.NextRunAt))
		}
		return models.AIAskResponse{
			Answer:            answer,
			Path:              "tool",
			Sources:           []models.AIAskSource{},
			CitedSources:      []int{},
			RejectedCitations: []int{},
			Caveats:           []string{"Queried directly from PostgreSQL collection status and live scheduler state (0 LLM calls)."},
			Provider:          reg.ID,
			Model:             reg.Model,
			AIGenerated:       false,
		}, true
	}

	// 2. Exact IOC lookup -> search_indicators (only when a strict IPv4/hash is present and no count/explain request).
	if exactIOCLookupLeadRe.MatchString(question) && !countOrRankCueRe.MatchString(question) && exec.registry.queries != nil {
		iocVal := mixedIPv4Re.FindString(question)
		if iocVal == "" {
			iocVal = mixedHashRe.FindString(question)
		}
		if iocVal != "" {
			rawArgs, _ := json.Marshal(map[string]any{"value": iocVal, "limit": 5})
			out := exec.Execute(ctx, 1, ToolSearchIndicators, rawArgs)
			if out.Error != "" {
				return buildToolErrorResponse(reg, "Indicator lookup failed: "+out.Error), true
			}
			lookup, ok := out.Payload.(models.IndicatorLookupResponse)
			if !ok {
				return buildToolErrorResponse(reg, "Indicator lookup payload was invalid."), true
			}
			if lookup.Total == 0 {
				return models.AIAskResponse{
					Answer:            fmt.Sprintf("No active stored pulses contain exact indicator %s.", iocVal),
					Path:              "no_results",
					Sources:           []models.AIAskSource{},
					CitedSources:      []int{},
					RejectedCitations: []int{},
					Caveats:           []string{"Exact lookup executed directly against PostgreSQL active indicators (0 LLM calls)."},
					NoResults:         true,
					Provider:          reg.ID,
					Model:             reg.Model,
					AIGenerated:       false,
				}, true
			}
			sources := make([]models.AIAskSource, 0, minInt(len(lookup.Results), 3))
			cited := make([]int, 0, minInt(len(lookup.Results), 3))
			seen := make(map[string]struct{}, 3)
			for _, m := range lookup.Results {
				if _, dup := seen[m.Pulse.ID]; dup {
					continue
				}
				seen[m.Pulse.ID] = struct{}{}
				num := len(sources) + 1
				mod := ""
				if m.Pulse.Modified != nil {
					mod = m.Pulse.Modified.UTC().Format(time.RFC3339)
				}
				sources = append(sources, models.AIAskSource{
					SourceNumber: num,
					PulseID:      m.Pulse.ID,
					Name:         truncateRunes(m.Pulse.Name, 160),
					Modified:     mod,
					Snippet:      truncateRunes(m.Pulse.Description, MaxAskSnippetLen),
					MatchedOn:    []string{"exact_ioc"},
					Cited:        true,
				})
				cited = append(cited, num)
				if len(sources) >= 3 {
					break
				}
			}
			answer := fmt.Sprintf("Exact indicator %s was found in %d stored pulse(s) (%d active indicator rows; first seen %s, last seen %s).",
				iocVal, lookup.DistinctPulses, lookup.Total, formatISTPtr(lookup.FirstSeen), formatISTPtr(lookup.LastSeen))
			return models.AIAskResponse{
				Answer:            answer,
				Path:              "tool",
				Sources:           sources,
				CitedSources:      cited,
				RejectedCitations: []int{},
				Caveats:           []string{"Queried directly from PostgreSQL via search_indicators (0 LLM calls)."},
				Provider:          reg.ID,
				Model:             reg.Model,
				AIGenerated:       false,
			}, true
		}
	}

	// 3. Exact PostgreSQL counts -> count_pulses (kills mixed refusals and silent ClickHouse mismatches).
	if countOrRankCueRe.MatchString(question) && !explainHybridCueRe.MatchString(question) && exec.registry.queries != nil {
		// Skip pure ranking/time-series/breakdown questions (let ClickHouse handle top N / over time / indicator types).
		if rankingOrSeriesCueRe.MatchString(question) || indicatorTypesCueRe.MatchString(question) {
			return models.AIAskResponse{}, false
		}

		country := strings.TrimSpace(req.Country)
		if country == "" {
			country = extractCanonicalCountry(question)
		}
		industry := strings.TrimSpace(req.Industry)
		if industry == "" {
			industry = extractCanonicalIndustry(question)
		}
		cve := mixedCVERe.FindString(question)
		atk := mixedAttackIDRe.FindString(question)
		hasMalware := malwareKeywordCueRe.MatchString(question)

		fromStr := strings.TrimSpace(req.ModifiedFrom)
		if fromStr == "" {
			fromStr = parsed.ModifiedFrom
		}
		toStr := strings.TrimSpace(req.ModifiedTo)
		if toStr == "" {
			toStr = parsed.ModifiedTo
		}

		// Unsupported severity count: explain honestly AND report exact text-match count via count_pulses(q="critical").
		if parsed.HasSeverityScope {
			argsMap := map[string]any{"q": "critical"}
			if country != "" {
				argsMap["country"] = country
			}
			if industry != "" {
				argsMap["industry"] = industry
			}
			rawArgs, _ := json.Marshal(argsMap)
			out := exec.Execute(ctx, 1, ToolCountPulses, rawArgs)
			if out.Error != "" {
				return buildToolErrorResponse(reg, "Unable to query keyword count: "+out.Error), true
			}
			cnt := extractCountFromPayload(out.Payload)
			return models.AIAskResponse{
				Answer:            fmt.Sprintf("ThreatScope and AlienVault OTX pulses do not have a severity or criticality field, so an exact severity count is not supported. However, PostgreSQL currently contains %d pulses whose name or description mentions the keyword \"critical\".", cnt),
				Path:              "tool",
				AnalyticsTotal:    int64(cnt),
				Sources:           []models.AIAskSource{},
				CitedSources:      []int{},
				RejectedCitations: []int{},
				Caveats:           []string{"OTX pulses have no severity column; count reflects keyword matches (q=critical) in PostgreSQL only (0 LLM calls)."},
				Provider:          reg.ID,
				Model:             reg.Model,
				AIGenerated:       false,
			}, true
		}

		// collected_at counts (exact PostgreSQL collected_at window).
		if parsed.TimestampField == TimestampFieldCollected {
			argsMap := map[string]any{}
			if country != "" {
				argsMap["country"] = country
			}
			if industry != "" {
				argsMap["industry"] = industry
			}
			if fromStr != "" {
				argsMap["collected_from"] = fromStr
			}
			if toStr != "" {
				argsMap["collected_to"] = toStr
			}
			rawArgs, _ := json.Marshal(argsMap)
			out := exec.Execute(ctx, 1, ToolCountPulses, rawArgs)
			if out.Error != "" {
				return buildToolErrorResponse(reg, "Unable to count collected pulses: "+out.Error), true
			}
			cnt := extractCountFromPayload(out.Payload)
			window := parsed.DateWindowLabel
			if window == "" {
				window = "all time"
			}
			return models.AIAskResponse{
				Answer:            fmt.Sprintf("PostgreSQL recorded %d pulses collected during %s%s.", cnt, window, formatCountScopeSuffix(country, industry, "", "", false)),
				Path:              "tool",
				AnalyticsTotal:    int64(cnt),
				Sources:           []models.AIAskSource{},
				CitedSources:      []int{},
				RejectedCitations: []int{},
				Caveats:           []string{"Exact count queried from PostgreSQL public.pulses.collected_at (0 LLM calls)."},
				Provider:          reg.ID,
				Model:             reg.Model,
				AIGenerated:       false,
			}, true
		}

		// Scoped PostgreSQL counts (country, industry, has_malware, CVE, ATT&CK, date range, or total database count).
		isScoped := country != "" || industry != "" || cve != "" || atk != "" || hasMalware || parsed.HasExplicitDays || dbCountTotalCueRe.MatchString(question)
		if isScoped {
			argsMap := map[string]any{}
			if country != "" {
				argsMap["country"] = country
			}
			if industry != "" {
				argsMap["industry"] = industry
			}
			if cve != "" {
				argsMap["cve"] = cve
			}
			if atk != "" {
				argsMap["attack_id"] = atk
			}
			if hasMalware {
				argsMap["has_malware"] = true
			}
			if fromStr != "" {
				argsMap["modified_from"] = fromStr
			}
			if toStr != "" {
				argsMap["modified_to"] = toStr
			}
			rawArgs, _ := json.Marshal(argsMap)
			out := exec.Execute(ctx, 1, ToolCountPulses, rawArgs)
			if out.Error != "" {
				return buildToolErrorResponse(reg, "Unable to count matching pulses: "+out.Error), true
			}
			cnt := extractCountFromPayload(out.Payload)
			window := parsed.DateWindowLabel
			if window == "" && fromStr != "" && toStr != "" {
				window = fromStr + " to " + toStr
			}
			if window != "" {
				window = " (" + window + ")"
			}
			answer := fmt.Sprintf("PostgreSQL contains %d matching pulses%s%s.", cnt, formatCountScopeSuffix(country, industry, cve, atk, hasMalware), window)
			return models.AIAskResponse{
				Answer:            answer,
				Path:              "tool",
				AnalyticsTotal:    int64(cnt),
				Sources:           []models.AIAskSource{},
				CitedSources:      []int{},
				RejectedCitations: []int{},
				Caveats:           []string{"Exact count queried directly from PostgreSQL via count_pulses (0 LLM calls)."},
				Provider:          reg.ID,
				Model:             reg.Model,
				AIGenerated:       false,
			}, true
		}
	}

	return models.AIAskResponse{}, false
}

func extractCountFromPayload(payload any) int {
	m, ok := payload.(map[string]any)
	if !ok {
		return 0
	}
	if v, ok := m["count"].(int); ok {
		return v
	}
	return 0
}

func formatCountScopeSuffix(country, industry, cve, atk string, hasMalware bool) string {
	var parts []string
	if hasMalware {
		parts = append(parts, "with malware family attribution")
	}
	if country != "" {
		parts = append(parts, "targeting "+country)
	}
	if industry != "" {
		parts = append(parts, "affecting "+industry)
	}
	if cve != "" {
		parts = append(parts, "referencing "+strings.ToUpper(cve))
	}
	if atk != "" {
		parts = append(parts, "using "+strings.ToUpper(atk))
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, ", ")
}

func buildToolErrorResponse(reg AIProviderRegistration, msg string) models.AIAskResponse {
	return models.AIAskResponse{
		Answer:            msg,
		Path:              "tool",
		Sources:           []models.AIAskSource{},
		CitedSources:      []int{},
		RejectedCitations: []int{},
		Caveats:           []string{"Tool execution failed safely without modifying data."},
		Provider:          reg.ID,
		Model:             reg.Model,
		AIGenerated:       false,
	}
}
