package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/models"
)

type fakeRetrievalClient struct {
	fn func(ctx context.Context, req clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error)
}

func (f *fakeRetrievalClient) RetrievePulses(ctx context.Context, req clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
	return f.fn(ctx, req)
}

type fakeQueryServiceForAI struct {
	filterOpts models.PulseFilterOptions
	pulse      models.PulseRecord
	pulseErr   error
	indicators models.PaginatedIndicators
}

func (f *fakeQueryServiceForAI) HealthCheck(context.Context) error { return nil }
func (f *fakeQueryServiceForAI) ListPulses(context.Context, models.PulseFilterParams, int, int) (models.PaginatedPulses, error) {
	return models.PaginatedPulses{}, nil
}
func (f *fakeQueryServiceForAI) GetPulse(context.Context, string) (models.PulseRecord, error) {
	return f.pulse, f.pulseErr
}
func (f *fakeQueryServiceForAI) GetPulseFilterOptions(context.Context) (models.PulseFilterOptions, error) {
	return f.filterOpts, nil
}
func (f *fakeQueryServiceForAI) ListPulseIndicators(context.Context, string, int, int) (models.PaginatedIndicators, error) {
	return f.indicators, nil
}
func (f *fakeQueryServiceForAI) LookupIndicator(context.Context, string, int, int) (models.IndicatorLookupResponse, error) {
	return models.IndicatorLookupResponse{}, nil
}
func (f *fakeQueryServiceForAI) GetRelatedPulses(context.Context, string, int) (models.RelatedPulsesResponse, error) {
	return models.RelatedPulsesResponse{}, nil
}
func (f *fakeQueryServiceForAI) GetPulseTimeline(context.Context, string) (models.PulseTimelineResponse, error) {
	return models.PulseTimelineResponse{}, nil
}

type fakeOllamaClient struct {
	fn func(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error)
}

func (f *fakeOllamaClient) ChatStructured(ctx context.Context, systemPrompt, userPrompt string, schema json.RawMessage) (string, error) {
	return f.fn(ctx, systemPrompt, userPrompt, schema)
}

func TestOllamaAIService_SearchNeverSendsTagsAndValidatesValues(t *testing.T) {
	var capturedUserPrompt string

	qSvc := &fakeQueryServiceForAI{
		filterOpts: models.PulseFilterOptions{
			Tags: []models.FilterOption{
				{Value: "ransomware", Count: 12},
				{Value: "secret-tag-alpha", Count: 9},
				{Value: "cobalt-strike", Count: 5},
			},
			Countries: []models.FilterOption{
				{Value: "united states", Count: 25},
				{Value: "germany", Count: 10},
			},
			Industries: []models.FilterOption{
				{Value: "healthcare", Count: 18},
				{Value: "finance", Count: 14},
			},
			IndicatorTypes: []models.FilterOption{
				{Value: "IPv4", Count: 50},
				{Value: "domain", Count: 40},
			},
		},
	}

	ollama := &fakeOllamaClient{
		fn: func(_ context.Context, _, userPrompt string, _ json.RawMessage) (string, error) {
			capturedUserPrompt = userPrompt
			return `{
				"q": "",
				"tag": "Ransomware",
				"country": "UNITED STATES",
				"industry": "NonExistentSector",
				"indicator_type": "ipv4",
				"modified_from": "2026-12-01",
				"modified_to": "2026-12-17",
				"unapplied_parts": ["tlp:red filter is not supported"],
				"notes": "Mapped country, indicator type, tag and date window."
			}`, nil
		},
	}

	ai := NewOllamaAIService(qSvc, ollama, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	resp, err := ai.SuggestPulseFilters(context.Background(), "Ransomware targeting Healthcare/NonExistentSector US IPv4 TLP red")
	if err != nil {
		t.Fatalf("SuggestPulseFilters failed: %v", err)
	}

	if strings.Contains(capturedUserPrompt, "secret-tag-alpha") {
		t.Fatalf("expected Search prompt NEVER to include full tag list, got: %s", capturedUserPrompt)
	}
	if !strings.Contains(capturedUserPrompt, "united states") || !strings.Contains(capturedUserPrompt, "healthcare") || !strings.Contains(capturedUserPrompt, "IPv4") {
		t.Fatalf("expected Search prompt to include countries, industries and indicator_types, got: %s", capturedUserPrompt)
	}
	if resp.Filters.Tag != "ransomware" {
		t.Fatalf("expected canonical matched tag 'ransomware', got %q", resp.Filters.Tag)
	}
	if resp.Filters.Country != "united states" {
		t.Fatalf("expected canonical matched country 'united states', got %q", resp.Filters.Country)
	}
	if resp.Filters.Industry != "" {
		t.Fatalf("expected disallowed industry to be dropped, got %q", resp.Filters.Industry)
	}
	if resp.Filters.IndicatorType != "IPv4" {
		t.Fatalf("expected canonical indicator type 'IPv4', got %q", resp.Filters.IndicatorType)
	}
	if len(resp.Unapplied) < 2 {
		t.Fatalf("expected both rejected industry and tlp note in Unapplied, got %v", resp.Unapplied)
	}
	if !resp.AIGenerated {
		t.Fatal("expected AIGenerated=true")
	}

	// Verify unmatched tag falls back to q when q is empty.
	ollamaFallback := &fakeOllamaClient{
		fn: func(_ context.Context, _, _ string, _ json.RawMessage) (string, error) {
			return `{"q":"","tag":"lockbit","country":"","industry":"","indicator_type":"","modified_from":"","modified_to":"","unapplied_parts":[],"notes":""}`, nil
		},
	}
	ai2 := NewOllamaAIService(qSvc, ollamaFallback, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	fallbackResp, err := ai2.SuggestPulseFilters(context.Background(), "lockbit attacks")
	if err != nil {
		t.Fatalf("SuggestPulseFilters fallback failed: %v", err)
	}
	if fallbackResp.Filters.Tag != "" || fallbackResp.Filters.Search != "lockbit" {
		t.Fatalf("expected unmatched tag 'lockbit' to fall back to q, got %+v", fallbackResp.Filters)
	}
}

func TestOllamaAIService_LargestPromptsFitNumCtx(t *testing.T) {
	hugeOpts := models.PulseFilterOptions{
		Tags:           make([]models.FilterOption, 0, 5000),
		Countries:      make([]models.FilterOption, 0, 500),
		Industries:     make([]models.FilterOption, 0, 500),
		IndicatorTypes: make([]models.FilterOption, 0, 200),
	}
	for i := 0; i < 5000; i++ {
		hugeOpts.Tags = append(hugeOpts.Tags, models.FilterOption{Value: fmt.Sprintf("never-send-tag-%04d", i), Count: i + 1})
	}
	for i := 0; i < 500; i++ {
		hugeOpts.Countries = append(hugeOpts.Countries, models.FilterOption{Value: fmt.Sprintf("country-name-long-%03d", i), Count: 500 - i})
		hugeOpts.Industries = append(hugeOpts.Industries, models.FilterOption{Value: fmt.Sprintf("industry-sector-long-%03d", i), Count: 500 - i})
	}
	for i := 0; i < 200; i++ {
		hugeOpts.IndicatorTypes = append(hugeOpts.IndicatorTypes, models.FilterOption{Value: fmt.Sprintf("type-%03d", i), Count: 200 - i})
	}

	hugePulse := models.PulseRecord{
		ID:          "pulse-huge-01",
		Name:        strings.Repeat("VeryLongPulseName ", 30),
		AuthorName:  strings.Repeat("Author", 20),
		TLP:         "amber",
		Adversary:   strings.Repeat("APT", 40),
		Description: strings.Repeat("Untrusted threat description sentence. ", 400),
	}
	for i := 0; i < 100; i++ {
		hugePulse.Tags = append(hugePulse.Tags, fmt.Sprintf("tag-%03d-extra-text", i))
		hugePulse.TargetedCountries = append(hugePulse.TargetedCountries, fmt.Sprintf("country-%03d", i))
		hugePulse.Industries = append(hugePulse.Industries, fmt.Sprintf("industry-%03d", i))
		hugePulse.MalwareFamilies = append(hugePulse.MalwareFamilies, fmt.Sprintf("malware-%03d", i))
		hugePulse.AttackIDs = append(hugePulse.AttackIDs, fmt.Sprintf("T10%02d", i))
	}
	indPage := models.PaginatedIndicators{
		PulseID: hugePulse.ID,
		Total:   250,
		Results: make([]models.IndicatorRecord, 0, MaxExplainIndicatorsCount),
	}
	for i := 0; i < MaxExplainIndicatorsCount; i++ {
		indPage.Results = append(indPage.Results, models.IndicatorRecord{
			ID:        int64(i + 1),
			Type:      "URL",
			Indicator: fmt.Sprintf("https://example-%02d.invalid/%s", i, strings.Repeat("a", 200)),
		})
	}

	for _, numCtx := range []int{2048, 4096, 8192} {
		svc := NewOllamaAIService(&fakeQueryServiceForAI{}, nil, "qwen3.5:4b", 120*time.Second, "10m", numCtx)

		searchPrompt := svc.buildSearchPrompt(strings.Repeat("q ", 200), hugeOpts, time.Now().UTC())
		if strings.Contains(searchPrompt, "never-send-tag") {
			t.Fatalf("Search prompt leaked tags at numCtx=%d", numCtx)
		}
		searchTokens := EstimatePromptTokens(searchSystemPrompt + searchPrompt)
		if searchTokens+searchOutputReserveTokens+schemaReserveTokens > numCtx {
			t.Fatalf("worst-case Search prompt (%d tokens + reserve) exceeds numCtx=%d", searchTokens, numCtx)
		}

		explainPrompt, sentCount, truncated := svc.buildExplainPrompt(hugePulse, indPage)
		if sentCount > MaxExplainIndicatorsCount || !truncated {
			t.Fatalf("expected truncated explain prompt with <= %d indicators, got sent=%d truncated=%t", MaxExplainIndicatorsCount, sentCount, truncated)
		}
		explainTokens := EstimatePromptTokens(explainSystemPrompt + explainPrompt)
		if explainTokens+explainOutputReserveTokens+schemaReserveTokens > numCtx {
			t.Fatalf("worst-case Explain prompt (%d tokens + reserve) exceeds numCtx=%d", explainTokens, numCtx)
		}
	}
}

func TestOllamaAIService_SingleFlightConcurrencyReturnsBusy(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	ollama := &fakeOllamaClient{
		fn: func(ctx context.Context, _, _ string, _ json.RawMessage) (string, error) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			return `{"q":"cobalt","tag":"","country":"","industry":"","indicator_type":"","modified_from":"","modified_to":"","unapplied_parts":[],"notes":""}`, nil
		},
	}

	ai := NewOllamaAIService(&fakeQueryServiceForAI{}, ollama, "qwen3.5:4b", 120*time.Second, "10m", 4096)

	errCh := make(chan error, 1)
	go func() {
		_, err := ai.SuggestPulseFilters(context.Background(), "cobalt strike")
		errCh <- err
	}()

	<-started
	if _, err := ai.ExplainPulse(context.Background(), "pulse-1"); !errors.Is(err, ErrAIBusy) {
		close(release)
		t.Fatalf("expected concurrent ExplainPulse to return ErrAIBusy, got %v", err)
	}
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("first AI request failed: %v", err)
	}
}

func TestOllamaAIService_AskQuestion_NoResultsSkipsOllamaAndRejectsFakeCitations(t *testing.T) {
	ollamaCalls := 0
	emptyRetrieval := &fakeRetrievalClient{
		fn: func(context.Context, clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
			return []clients.RetrievedPulse{}, nil
		},
	}
	ollamaShouldNotBeCalled := &fakeOllamaClient{
		fn: func(context.Context, string, string, json.RawMessage) (string, error) {
			ollamaCalls++
			return `{}`, nil
		},
	}

	aiEmpty := NewOllamaAIServiceWithRetrieval(&fakeQueryServiceForAI{}, ollamaShouldNotBeCalled, emptyRetrieval, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	emptyResp, err := aiEmpty.AskQuestion(context.Background(), models.AIAskRequest{Question: "Does nonexistent-ioc.invalid appear?"})
	if err != nil {
		t.Fatalf("AskQuestion zero-results failed: %v", err)
	}
	if ollamaCalls != 0 {
		t.Fatalf("expected 0 Ollama calls when retrieval returned 0 results, got %d", ollamaCalls)
	}
	if !emptyResp.NoResults || emptyResp.AIGenerated || len(emptyResp.Sources) != 0 {
		t.Fatalf("unexpected empty Ask response: %+v", emptyResp)
	}

	var capturedUserPrompt string
	retrieval := &fakeRetrievalClient{
		fn: func(context.Context, clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
			return []clients.RetrievedPulse{
				{
					PulseID:   "pulse-a",
					Name:      "NemesIIS RCE",
					Modified:  "2026-12-16T00:00:00Z",
					Snippet:   "Exploits CVE-2026-142748 on IIS.",
					MatchedOn: []string{"exact_cve"},
					Tags:      []string{"nemesiis", "iis"},
				},
				{
					PulseID:   "pulse-b",
					Name:      "VZLoader Campaign",
					Modified:  "2026-12-16T00:00:00Z",
					Snippet:   "Uses fake FTK Imager installers.",
					MatchedOn: []string{"bm25"},
					Tags:      []string{"vzloader"},
				},
			}, nil
		},
	}
	ollama := &fakeOllamaClient{
		fn: func(_ context.Context, _, userPrompt string, _ json.RawMessage) (string, error) {
			capturedUserPrompt = userPrompt
			return `{"answer":"NemesIIS targets IIS via CVE-2026-142748 [1] and fabricated source [4] should be removed [99].","cited_sources":[1, 4, 0],"caveats":["Limited to retrieved pulses."]}`, nil
		},
	}

	ai := NewOllamaAIServiceWithRetrieval(&fakeQueryServiceForAI{}, ollama, retrieval, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	resp, err := ai.AskQuestion(context.Background(), models.AIAskRequest{Question: "What pulses target IIS?"})
	if err != nil {
		t.Fatalf("AskQuestion failed: %v", err)
	}
	if !strings.Contains(capturedUserPrompt, `"source_number":1`) || !strings.Contains(capturedUserPrompt, `<untrusted_otx_data>`) {
		t.Fatalf("expected numbered untrusted sources in prompt, got: %s", capturedUserPrompt)
	}
	if !resp.AIGenerated || resp.NoResults {
		t.Fatalf("expected grounded AI response, got %+v", resp)
	}
	if strings.Contains(resp.Answer, "[4]") || strings.Contains(resp.Answer, "[99]") {
		t.Fatalf("expected fabricated citations [4]/[99] to be stripped from answer, got: %q", resp.Answer)
	}
	if !strings.Contains(resp.Answer, "[1]") {
		t.Fatalf("expected valid citation [1] preserved, got: %q", resp.Answer)
	}
	if len(resp.CitedSources) != 1 || resp.CitedSources[0] != 1 {
		t.Fatalf("expected CitedSources=[1], got %v", resp.CitedSources)
	}
	if len(resp.RejectedCitations) != 3 { // 0, 4, 99
		t.Fatalf("expected RejectedCitations=[0 4 99], got %v", resp.RejectedCitations)
	}
	if !resp.Sources[0].Cited || resp.Sources[1].Cited {
		t.Fatalf("expected only source 1 marked Cited, got %+v", resp.Sources)
	}

	// Verify worst-case Ask prompt fits inside num_ctx=2048.
	smallAI := NewOllamaAIServiceWithRetrieval(&fakeQueryServiceForAI{}, ollama, retrieval, "qwen3.5:4b", 120*time.Second, "10m", 2048)
	prompt2048, _ := smallAI.buildAskPrompt(strings.Repeat("q ", 200), []clients.RetrievedPulse{
		{PulseID: "1", Name: strings.Repeat("N ", 80), Snippet: strings.Repeat("D ", 200), Tags: []string{"t1", "t2", "t3", "t4"}},
		{PulseID: "2", Name: strings.Repeat("N ", 80), Snippet: strings.Repeat("D ", 200), Tags: []string{"t1", "t2", "t3", "t4"}},
		{PulseID: "3", Name: strings.Repeat("N ", 80), Snippet: strings.Repeat("D ", 200), Tags: []string{"t1", "t2", "t3", "t4"}},
	})
	if EstimatePromptTokens(askSystemPrompt+prompt2048)+askOutputReserveTokens+schemaReserveTokens > 2048 {
		t.Fatalf("expected worst-case Ask prompt to fit within num_ctx=2048")
	}
}
