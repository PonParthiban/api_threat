package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/models"
)

func TestParseAskQuery_DatesISTRecencyAndGuards(t *testing.T) {
	// 2026-12-31 20:00 UTC is 2027-01-01 01:30 IST.
	nowUTC := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)

	today := ParseAskQuery("How many threats were collected today?", nowUTC)
	if today.TimestampField != TimestampFieldCollected || today.Days != 1 || !today.HasExplicitDays {
		t.Fatalf("unexpected today parse: %+v", today)
	}
	if !strings.HasPrefix(today.ModifiedFrom, "2026-12-31T18:30:00Z") {
		t.Fatalf("expected IST midnight (2026-12-31T18:30:00Z), got %q", today.ModifiedFrom)
	}

	yest := ParseAskQuery("Pulses updated yesterday", nowUTC)
	if yest.TimestampField != TimestampFieldModified || !strings.HasPrefix(yest.ModifiedFrom, "2026-12-30T18:30:00Z") {
		t.Fatalf("unexpected yesterday parse: %+v", yest)
	}

	rng := ParseAskQuery("Show threats between 2026-12-20 and 2026-12-31.", nowUTC)
	if rng.ModifiedFrom != "2026-12-20" || rng.ModifiedTo != "2026-12-31" || rng.SortBy != "recent" || rng.CleanedQuery != "" {
		t.Fatalf("unexpected range parse: %+v", rng)
	}

	latest := ParseAskQuery("Show me the most recently modified pulses.", nowUTC)
	if latest.SortBy != "recent" || latest.CleanedQuery != "" {
		t.Fatalf("expected recency-only query cleared with sort_by=recent, got %+v", latest)
	}

	latestRansom := ParseAskQuery("What are the latest ransomware reports?", nowUTC)
	if latestRansom.SortBy != "recent" || !strings.Contains(strings.ToLower(latestRansom.CleanedQuery), "ransomware") {
		t.Fatalf("expected topic retained with sort_by=recent, got %+v", latestRansom)
	}

	sev := ParseAskQuery("How many critical threats are in the database?", nowUTC)
	if !sev.HasSeverityScope {
		t.Fatalf("expected HasSeverityScope=true, got %+v", sev)
	}

	fin := ParseAskQuery("How many malware pulses affect the finance industry?", nowUTC)
	if !fin.HasFilterScope {
		t.Fatalf("expected HasFilterScope=true, got %+v", fin)
	}

	amb := ParseAskQuery("Tell me about the attack.", nowUTC)
	if !amb.IsAmbiguous {
		t.Fatalf("expected IsAmbiguous=true, got %+v", amb)
	}
}

func TestBuildAskPrompt_IncludesExactMatchEvidence(t *testing.T) {
	svc := NewMultiProviderAIService(nil, nil, nil, 30*time.Second, "10m", 4096)
	prompt, sources := svc.buildAskPrompt("Search IOC 149.104.111.71 and T1027", []clients.RetrievedPulse{
		{
			PulseID:          "p1",
			Name:             "Edge Intrusion",
			Modified:         "2026-12-31T00:00:00Z",
			Snippet:          "General summary.",
			MatchedOn:        []string{"exact_attack_id", "exact_ioc"},
			MatchedIOCs:      []string{"149.104.111.71"},
			MatchedAttackIDs: []string{"T1027"},
			MalwareFamilies:  []string{"Cobalt Strike"},
			AttackIDs:        []string{"T1027", "T1059"},
			Adversary:        "Rhysida",
		},
	})
	if len(sources) != 1 {
		t.Fatalf("expected 1 source, got %d", len(sources))
	}
	for _, want := range []string{`"matched_on"`, `"matched_iocs"`, `"149.104.111.71"`, `"matched_attack_ids"`, `"T1027 (Obfuscated Files or Information)"`, `"Cobalt Strike"`, `"Rhysida"`} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("expected prompt to include %s, got: %s", want, prompt)
		}
	}
}

type noopLLMClient struct{ calls int }

func (n *noopLLMClient) ChatStructured(ctx context.Context, sys, usr string, schema json.RawMessage) (string, error) {
	n.calls++
	return `{"answer":"ok","cited_sources":[],"caveats":[]}`, nil
}

func TestAskQuestion_DeterministicGuardsAndTraceCache(t *testing.T) {
	llm := &noopLLMClient{}
	svc := NewMultiProviderAIService(
		&fakeQueryServiceForAI{},
		nil,
		[]AIProviderRegistration{{ID: AIProviderOllama, Label: AIProviderLabelOllama, Model: "qwen3.5:4b", Cloud: false, Client: llm}},
		30*time.Second,
		"10m",
		4096,
	)

	// Ambiguous question -> clarification with 0 LLM calls + cached trace.
	ambResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "Tell me about the attack."})
	if err != nil {
		t.Fatalf("ambiguous AskQuestion failed: %v", err)
	}
	if ambResp.Path != "clarification" || ambResp.TraceID == "" || ambResp.Trace != nil {
		t.Fatalf("unexpected ambiguous response: %+v", ambResp)
	}
	if _, ok := svc.GetCachedTrace(ambResp.TraceID); !ok {
		t.Fatalf("expected trace_id %q cached", ambResp.TraceID)
	}

	// Severity count -> honest tool disclaimer + keyword count, 0 LLM calls.
	sevResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "How many critical threats are in the database?"})
	if err != nil || sevResp.Path != "tool" || !strings.Contains(sevResp.Answer, "do not have a severity") || llm.calls != 0 {
		t.Fatalf("expected honest severity disclaimer via tool with 0 LLM calls, got resp=%+v err=%v calls=%d", sevResp, err, llm.calls)
	}

	// collected_at count -> exact PostgreSQL tool query, 0 LLM calls.
	colResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "How many threats were collected today?"})
	if err != nil || colResp.Path != "tool" || llm.calls != 0 {
		t.Fatalf("expected collected_at count via tool with 0 LLM calls, got resp=%+v err=%v calls=%d", colResp, err, llm.calls)
	}
}
