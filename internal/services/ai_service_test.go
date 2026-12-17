package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"
)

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
