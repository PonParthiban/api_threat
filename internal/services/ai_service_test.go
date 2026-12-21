package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestMultiProviderAIService_NVIDIAMoonshotRoutingLoggingAndGuards(t *testing.T) {
	ollamaCalls := 0
	moonshotCalls := 0
	nvidiaCalls := 0

	blockNVIDIA := make(chan struct{})
	nvidiaStarted := make(chan struct{}, 1)

	qSvc := &fakeQueryServiceForAI{
		pulse: models.PulseRecord{
			ID:          "pulse-nvidia",
			Name:        "Test Pulse",
			Description: "Sample threat report.",
		},
		indicators: models.PaginatedIndicators{Total: 0},
	}
	retClient := &fakeRetrievalClient{
		fn: func(context.Context, clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
			return []clients.RetrievedPulse{
				{
					PulseID:   "pulse-nvidia",
					Name:      "Test Pulse",
					Modified:  "2026-12-18T00:00:00Z",
					Snippet:   "Observed CVE-2026-142748 activity.",
					MatchedOn: []string{"exact_cve"},
				},
			}, nil
		},
	}

	var loggedLines []string
	svc := NewMultiProviderAIService(
		qSvc,
		retClient,
		[]AIProviderRegistration{
			{
				ID:    AIProviderOllama,
				Label: AIProviderLabelOllama,
				Model: "qwen3.5:4b",
				Cloud: false,
				Client: &fakeOllamaClient{fn: func(context.Context, string, string, json.RawMessage) (string, error) {
					ollamaCalls++
					return `{"summary":"Local summary","key_themes":[],"suggested_checks":[],"caveats":[]}`, nil
				}},
			},
			{
				ID:    AIProviderMoonshot,
				Label: AIProviderLabelMoonshot,
				Model: "kimi-k2-0711-preview",
				Cloud: true,
				Client: &fakeOllamaClient{fn: func(context.Context, string, string, json.RawMessage) (string, error) {
					moonshotCalls++
					return `{"summary":"Moonshot summary","key_themes":[],"suggested_checks":[],"caveats":[]}`, nil
				}},
			},
			{
				ID:    AIProviderNVIDIA,
				Label: AIProviderLabelNVIDIA,
				Model: "moonshotai/kimi-k2-instruct",
				Cloud: true,
				Client: &fakeOllamaClient{fn: func(context.Context, string, string, json.RawMessage) (string, error) {
					nvidiaCalls++
					select {
					case nvidiaStarted <- struct{}{}:
					default:
					}
					<-blockNVIDIA
					return `{"answer":"Verified [1] and bogus [7].","cited_sources":[1,7],"caveats":[]}`, nil
				}},
			},
		},
		120*time.Second,
		"10m",
		4096,
	)
	svc.logFn = func(format string, args ...any) {
		loggedLines = append(loggedLines, fmt.Sprintf(format, args...))
	}

	st := svc.Status()
	if !st.Configured || st.DefaultProvider != AIProviderOllama || len(st.Providers) != 3 {
		t.Fatalf("unexpected multi-provider status: %+v", st)
	}
	if st.Providers[2].ID != AIProviderNVIDIA || st.Providers[2].Label != "NVIDIA (cloud, Kimi)" || !st.Providers[2].Cloud {
		t.Fatalf("unexpected NVIDIA metadata: %+v", st.Providers[2])
	}

	// Removed or unsupported provider rejected cleanly.
	if _, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "secret query", Provider: "huggingface"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported provider, got %v", err)
	}

	// Moonshot ExplainPulse logs provider + duration_ms, never question/pulse secret text.
	explainResp, err := svc.ExplainPulseWithProvider(context.Background(), "pulse-nvidia", AIProviderMoonshot)
	if err != nil {
		t.Fatalf("ExplainPulseWithProvider moonshot failed: %v", err)
	}
	if explainResp.Provider != AIProviderMoonshot || moonshotCalls != 1 {
		t.Fatalf("expected moonshot execution, got resp=%+v calls=%d", explainResp, moonshotCalls)
	}

	// Concurrent NVIDIA Ask blocks local Ollama with ErrAIBusy (shared single-flight guard).
	askDone := make(chan models.AIAskResponse, 1)
	askErrCh := make(chan error, 1)
	go func() {
		r, aErr := svc.AskQuestion(context.Background(), models.AIAskRequest{
			Question: "SENSITIVE_QUESTION_DO_NOT_LOG CVE-2026-142748",
			Provider: AIProviderNVIDIA,
		})
		askDone <- r
		askErrCh <- aErr
	}()
	<-nvidiaStarted

	if _, busyErr := svc.ExplainPulseWithProvider(context.Background(), "pulse-nvidia", AIProviderOllama); !errors.Is(busyErr, ErrAIBusy) {
		t.Fatalf("expected ErrAIBusy while NVIDIA request is active, got %v", busyErr)
	}

	close(blockNVIDIA)
	if aErr := <-askErrCh; aErr != nil {
		t.Fatalf("AskQuestion nvidia failed: %v", aErr)
	}
	askResp := <-askDone
	if askResp.Provider != AIProviderNVIDIA || nvidiaCalls != 1 || len(askResp.CitedSources) != 1 || len(askResp.RejectedCitations) != 1 || askResp.RejectedCitations[0] != 7 {
		t.Fatalf("unexpected NVIDIA Ask citation validation/provider result: %+v", askResp)
	}

	// Ollama explain does not emit cloud provider log.
	if _, err := svc.ExplainPulseWithProvider(context.Background(), "pulse-nvidia", AIProviderOllama); err != nil {
		t.Fatalf("ExplainPulseWithProvider ollama failed: %v", err)
	}
	if ollamaCalls != 1 {
		t.Fatalf("expected 1 ollama call, got %d", ollamaCalls)
	}

	// Only 2 cloud log lines (moonshot + nvidia) with provider & duration_ms and WITHOUT question text.
	if len(loggedLines) != 2 {
		t.Fatalf("expected 2 cloud log entries, got %d: %v", len(loggedLines), loggedLines)
	}
	if !strings.Contains(loggedLines[0], "provider=moonshot") || !strings.Contains(loggedLines[0], "duration_ms=") {
		t.Fatalf("unexpected moonshot log format: %q", loggedLines[0])
	}
	if !strings.Contains(loggedLines[1], "provider=nvidia") || !strings.Contains(loggedLines[1], "duration_ms=") {
		t.Fatalf("unexpected nvidia log format: %q", loggedLines[1])
	}
	for _, entry := range loggedLines {
		if strings.Contains(entry, "SENSITIVE_QUESTION_DO_NOT_LOG") {
			t.Fatalf("cloud log must NOT contain question text: %q", entry)
		}
	}

	// Service without NVIDIA key hides NVIDIA in Status and rejects provider="nvidia".
	noNVIDIASvc := NewOllamaAIServiceWithRetrieval(qSvc, &fakeOllamaClient{
		fn: func(context.Context, string, string, json.RawMessage) (string, error) { return `{}`, nil },
	}, retClient, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	for _, opt := range noNVIDIASvc.Status().Providers {
		if opt.ID == AIProviderNVIDIA || opt.ID == AIProviderMoonshot {
			t.Fatalf("unconfigured cloud provider %q must be hidden from Status()", opt.ID)
		}
	}
	if _, err := noNVIDIASvc.AskQuestion(context.Background(), models.AIAskRequest{Question: "test", Provider: AIProviderNVIDIA}); !errors.Is(err, ErrAIServiceDisabled) {
		t.Fatalf("expected ErrAIServiceDisabled when nvidia is unconfigured, got %v", err)
	}
}

type fakeAnalyticsQueryForAI struct {
	pulsesOverTimeFn func(ctx context.Context, days int) ([]models.TimelinePoint, error)
	indicatorTypesFn func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	topMalwareFn     func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	topCountriesFn   func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	topIndustriesFn  func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
}

func (f *fakeAnalyticsQueryForAI) PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error) {
	if f.pulsesOverTimeFn != nil {
		return f.pulsesOverTimeFn(ctx, days)
	}
	return []models.TimelinePoint{}, nil
}

func (f *fakeAnalyticsQueryForAI) IndicatorTypes(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.indicatorTypesFn != nil {
		return f.indicatorTypesFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsQueryForAI) TopMalwareFamilies(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.topMalwareFn != nil {
		return f.topMalwareFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsQueryForAI) TopCountries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.topCountriesFn != nil {
		return f.topCountriesFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsQueryForAI) TopIndustries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.topIndustriesFn != nil {
		return f.topIndustriesFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsQueryForAI) CVETrends(context.Context, int, int) (models.CVETrendsReport, error) {
	return models.CVETrendsReport{}, nil
}

func (f *fakeAnalyticsQueryForAI) AttackAnalytics(context.Context, int, int) (models.AttackAnalyticsReport, error) {
	return models.AttackAnalyticsReport{}, nil
}

func (f *fakeAnalyticsQueryForAI) IOCActivity(context.Context, int, int) (models.IOCActivityReport, error) {
	return models.IOCActivityReport{}, nil
}

func (f *fakeAnalyticsQueryForAI) ThreatCorrelation(context.Context, int, int) (models.ThreatCorrelationReport, error) {
	return models.ThreatCorrelationReport{}, nil
}

func TestAskQuestion_CountOverrideLookupCitationsAndMixedFallback(t *testing.T) {
	retrievalCalls := 0
	analyticsCalls := 0

	analyticsStub := &fakeAnalyticsQueryForAI{
		pulsesOverTimeFn: func(_ context.Context, days int) ([]models.TimelinePoint, error) {
			analyticsCalls++
			if days != 30 {
				t.Fatalf("expected days=30 for PulsesOverTime, got %d", days)
			}
			return []models.TimelinePoint{
				{Date: "2026-12-17", Count: 1000},
				{Date: "2026-12-18", Count: 337},
			}, nil
		},
		topMalwareFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			analyticsCalls++
			return []models.CategoryCount{
				{Name: "APT29Loader", Count: 42},
				{Name: "XMRig", Count: 12},
			}, nil
		},
	}

	retStub := &fakeRetrievalClient{
		fn: func(_ context.Context, req clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
			retrievalCalls++
			return []clients.RetrievedPulse{
				{
					PulseID:   "pulse-lookup-1",
					Name:      "NemesIIS RCE",
					Modified:  "2026-12-18T00:00:00Z",
					Snippet:   "Targets IIS servers.",
					MatchedOn: []string{"bm25"},
				},
			}, nil
		},
	}

	var sawDeceptiveNumberAttempt bool
	var sawTypoClassifyPrompt bool

	llmStub := &fakeOllamaClient{
		fn: func(_ context.Context, systemPrompt, userPrompt string, _ json.RawMessage) (string, error) {
			switch {
			case strings.Contains(systemPrompt, "Classify a ThreatScope user question BEFORE retrieval"):
				if strings.Contains(userPrompt, "threads") {
					sawTypoClassifyPrompt = true
					return `{"intent":"lookup","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":""}`, nil
				}
				if strings.Contains(userPrompt, "CVE-2026-142748") {
					// Even if a classifier tried to output count_or_rank with a CVE, Go guard catches it cleanly as mixed.
					return `{"intent":"count_or_rank","metric":"pulses_over_time","days":30,"limit":10,"country":"","industry":"","mixed_reason":""}`, nil
				}
				if strings.Contains(userPrompt, "top malware") {
					return `{"intent":"count_or_rank","metric":"top_malware","days":30,"limit":5,"country":"","industry":"","mixed_reason":""}`, nil
				}
				return `{"intent":"count_or_rank","metric":"pulses_over_time","days":30,"limit":10,"country":"","industry":"","mixed_reason":""}`, nil

			case strings.Contains(systemPrompt, "ONLY the exact analytics numbers inside <analytics_numbers>"):
				if strings.Contains(userPrompt, `"primary_total":1337`) {
					// Mock LLM attempts to alter ClickHouse number 1337 -> 9999; Go MUST override it!
					sawDeceptiveNumberAttempt = true
					return `{"answer":"There are approximately 9999 collected pulses in the last 30 days."}`, nil
				}
				// Faithful phrasing containing digit-bearing item name APT29Loader and real counts 42 and 12.
				return `{"answer":"Over the last 30 days, APT29Loader led with 42 pulses followed by XMRig with 12 pulses."}`, nil

			default:
				// Retrieval answer path
				return `{"answer":"NemesIIS threads hit IIS hosts [1] (fabricated [8] stripped).","cited_sources":[1,8],"caveats":[]}`, nil
			}
		},
	}

	svc := NewMultiProviderAIServiceWithAnalytics(
		&fakeQueryServiceForAI{},
		retStub,
		analyticsStub,
		[]AIProviderRegistration{
			{ID: AIProviderOllama, Label: AIProviderLabelOllama, Model: "qwen3.5:4b", Cloud: false, Client: llmStub},
		},
		120*time.Second,
		"10m",
		4096,
	)

	// 1. Count question: ClickHouse returns 1337, mock LLM tries 9999 -> Go overrides with deterministic sentence preserving 1337.
	countResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "How many pulses in the last 30 days?"})
	if err != nil {
		t.Fatalf("count AskQuestion failed: %v", err)
	}
	if !sawDeceptiveNumberAttempt {
		t.Fatal("expected phrasing call to attempt altering 1337 -> 9999")
	}
	if retrievalCalls != 0 {
		t.Fatalf("expected 0 retrieval calls for count_or_rank, got %d", retrievalCalls)
	}
	if countResp.Path != "analytics" || countResp.AnalyticsTotal != 1337 {
		t.Fatalf("expected path=analytics and AnalyticsTotal=1337, got path=%q total=%d", countResp.Path, countResp.AnalyticsTotal)
	}
	if strings.Contains(countResp.Answer, "9999") || !strings.Contains(countResp.Answer, "1337") {
		t.Fatalf("expected deterministic fallback to preserve 1337 and reject 9999, got: %q", countResp.Answer)
	}
	if countResp.AIGenerated {
		t.Fatalf("expected AIGenerated=false when Go overrides altered LLM count, got %+v", countResp)
	}

	// 2. Ranking question: faithful phrasing accepted alongside exact ClickHouse items (even with digits in "APT29Loader").
	rankResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "What are the top malware families over 30 days?"})
	if err != nil {
		t.Fatalf("ranking AskQuestion failed: %v", err)
	}
	if rankResp.Path != "analytics" || !rankResp.AIGenerated || len(rankResp.AnalyticsItems) != 2 || rankResp.AnalyticsItems[0].Count != 42 {
		t.Fatalf("unexpected ranking Ask response: %+v", rankResp)
	}

	// 3. Lookup question with minor typo ("threads"): calls retrieval and validates citations.
	lookupResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "Tell me about NemesIIS threads"})
	if err != nil {
		t.Fatalf("lookup AskQuestion failed: %v", err)
	}
	if !sawTypoClassifyPrompt || retrievalCalls != 1 {
		t.Fatalf("expected typo lookup classified and retrieval called once, got typo=%v retrievalCalls=%d", sawTypoClassifyPrompt, retrievalCalls)
	}
	if lookupResp.Path != "retrieval" || !strings.Contains(lookupResp.Answer, "[1]") || strings.Contains(lookupResp.Answer, "[8]") {
		t.Fatalf("unexpected lookup Ask response: %+v", lookupResp)
	}
	if len(lookupResp.CitedSources) != 1 || len(lookupResp.RejectedCitations) != 1 || lookupResp.RejectedCitations[0] != 8 {
		t.Fatalf("unexpected citation validation on lookup: %+v", lookupResp)
	}

	// 4. Mixed question ("how many pulses mention CVE-2026-142748"): skips retrieval & analytics, returns fallback guidance.
	beforeAnalytics := analyticsCalls
	beforeRetrieval := retrievalCalls
	mixedResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{Question: "How many pulses mention CVE-2026-142748?"})
	if err != nil {
		t.Fatalf("mixed AskQuestion failed: %v", err)
	}
	if analyticsCalls != beforeAnalytics || retrievalCalls != beforeRetrieval {
		t.Fatalf("mixed question must call neither ClickHouse nor retrieval; calls changed")
	}
	if mixedResp.Path != "mixed" || mixedResp.AIGenerated || !strings.Contains(mixedResp.Answer, "Pulses Search") || !strings.Contains(mixedResp.Answer, "Threat Analytics") {
		t.Fatalf("unexpected mixed Ask response: %+v", mixedResp)
	}
}


func TestAskQuestion_TracePathsAndDefaultDisabled(t *testing.T) {
	retSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total_candidates": 2,
			"results": [
				{
					"pulse_id": "pulse-phish-1",
					"name": "Credential Phishing Wave",
					"modified": "2026-12-10T00:00:00Z",
					"snippet": "Targets enterprise Microsoft 365 logins with adversary-in-the-middle proxies.",
					"matched_on": ["name", "tags"],
					"tags": ["phishing", "aitm"],
					"targeted_countries": ["United States"],
					"industries": ["Finance"],
					"score": 8.42
				},
				{
					"pulse_id": "pulse-phish-2",
					"name": "Invoice Lure Malware",
					"modified": "2026-12-09T00:00:00Z",
					"snippet": "HTML smuggling delivery.",
					"matched_on": ["description"],
					"tags": ["phishing"],
					"targeted_countries": [],
					"industries": [],
					"score": 5.10
				}
			]
		}`))
	}))
	defer retSrv.Close()

	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sys := body.Messages[0].Content
		usr := body.Messages[1].Content

		var reply string
		switch {
		case strings.Contains(sys, "Classify a ThreatScope user question BEFORE retrieval"):
			if strings.Contains(usr, "explain their techniques") {
				reply = `{"intent":"mixed","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":"Combines counting phishing attacks with explaining campaign techniques."}`
			} else if strings.Contains(usr, "How many threat pulses") {
				reply = `{"intent":"count_or_rank","metric":"pulses_over_time","days":30,"limit":10,"country":"","industry":"","mixed_reason":""}`
			} else {
				reply = `{"intent":"lookup","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":""}`
			}
		case strings.Contains(sys, "ONLY the exact analytics numbers"):
			reply = `{"answer":"Live ClickHouse analytics recorded 215 collected pulses across the last 30 days."}`
		default:
			reply = `{"answer":"Recent phishing campaigns use AiTM proxy lures targeting Microsoft 365 credentials [1] alongside HTML smuggling [2]. Unknown phantom ref [9].","cited_sources":[1,2,9],"caveats":["Limited to collected pulses."]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{
			"id":"cmpl-trace",
			"choices":[{"message":{"role":"assistant","content":%q}}],
			"usage":{"prompt_tokens":210,"completion_tokens":45,"total_tokens":255}
		}`, reply)))
	}))
	defer modelSrv.Close()

	aiClient, err := clients.NewHTTPOpenAICompatClient(clients.OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  modelSrv.URL,
		APIKey:   "nvapi_trace_test",
		Model:    "moonshotai/kimi-k3.1-pro",
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}
	retClient, err := clients.NewHTTPRetrievalClient(retSrv.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient failed: %v", err)
	}

	analyticsMock := &fakeAnalyticsQueryForAI{
		pulsesOverTimeFn: func(_ context.Context, days int) ([]models.TimelinePoint, error) {
			return []models.TimelinePoint{
				{Date: "2026-12-09", Count: 95},
				{Date: "2026-12-10", Count: 120},
			}, nil
		},
	}

	svc := NewMultiProviderAIServiceWithAnalytics(
		&fakeQueryServiceForAI{},
		retClient,
		analyticsMock,
		[]AIProviderRegistration{
			{ID: AIProviderNVIDIA, Label: AIProviderLabelNVIDIA, Model: "moonshotai/kimi-k3.1-pro", Cloud: true, Client: aiClient},
		},
		30*time.Second,
		"10m",
		4096,
	)

	// 0. Default include_trace=false must omit trace object cleanly.
	noTraceResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question: "What are the recent phishing campaigns?",
	})
	if err != nil {
		t.Fatalf("AskQuestion without trace failed: %v", err)
	}
	if noTraceResp.Trace != nil {
		t.Fatalf("expected Trace=nil when include_trace=false, got %+v", noTraceResp.Trace)
	}
	rawNoTrace, _ := json.Marshal(noTraceResp)
	if strings.Contains(string(rawNoTrace), `"trace"`) {
		t.Fatalf("expected JSON without trace field when include_trace=false: %s", string(rawNoTrace))
	}

	// 1. Lookup path with include_trace=true
	lookupResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "What are the recent phishing campaigns?",
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("lookup with trace failed: %v", err)
	}
	if lookupResp.Trace == nil || lookupResp.Trace.Classification == nil || lookupResp.Trace.Retrieval == nil {
		t.Fatalf("expected Classification and Retrieval trace sections on lookup: %+v", lookupResp.Trace)
	}
	if lookupResp.Trace.Analytics != nil {
		t.Fatalf("did not expect Analytics trace section on lookup path: %+v", lookupResp.Trace.Analytics)
	}
	if lookupResp.Trace.Classification.SelectedPath != "lookup" || lookupResp.Trace.Classification.ClassificationSource != "deterministic" {
		t.Fatalf("expected deterministic lookup classification, got %+v", lookupResp.Trace.Classification)
	}
	if lookupResp.Trace.Retrieval.ResultCount != 2 || len(lookupResp.Trace.Retrieval.Hits) != 2 || lookupResp.Trace.Retrieval.Hits[0].PulseID != "pulse-phish-1" {
		t.Fatalf("unexpected retrieval trace hits: %+v", lookupResp.Trace.Retrieval)
	}
	if lookupResp.Trace.LLMCallCount != 1 || len(lookupResp.Trace.LLMCalls) != 1 ||
		lookupResp.Trace.LLMCalls[0].Operation != "answer_generation" {
		t.Fatalf("expected 1 deterministic fast-path answer_generation LLM call, got count=%d calls=%+v", lookupResp.Trace.LLMCallCount, lookupResp.Trace.LLMCalls)
	}
	ansCall := lookupResp.Trace.LLMCalls[0]
	if !strings.Contains(ansCall.ContextPayload, "<untrusted_otx_data>") || !strings.Contains(ansCall.ContextPayload, "pulse-phish-1") {
		t.Fatalf("expected bounded context payload in answer_generation call, got %q", ansCall.ContextPayload)
	}
	if ansCall.ValidationResult != "passed_with_sanitization" || !ansCall.TokenUsage.Available || ansCall.TokenUsage.TotalTokens != 255 {
		t.Fatalf("expected passed_with_sanitization + token usage=255, got %+v", ansCall)
	}
	if len(lookupResp.Trace.Final.RejectedCitations) != 1 || lookupResp.Trace.Final.RejectedCitations[0] != 9 {
		t.Fatalf("expected rejected citation [9] in final trace, got %+v", lookupResp.Trace.Final)
	}

	// 1b. Ambiguous phrasing falls back to LLM classification + answer generation (2 LLM calls).
	ambResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "Are phishing kits targeting Microsoft logins right now?",
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("ambiguous lookup with trace failed: %v", err)
	}
	if ambResp.Trace == nil || ambResp.Trace.Classification == nil || ambResp.Trace.Classification.ClassificationSource != "llm_fallback" {
		t.Fatalf("expected llm_fallback classification source for ambiguous query, got %+v", ambResp.Trace)
	}
	if ambResp.Trace.LLMCallCount != 2 || len(ambResp.Trace.LLMCalls) != 2 ||
		ambResp.Trace.LLMCalls[0].Operation != "classification" ||
		ambResp.Trace.LLMCalls[1].Operation != "answer_generation" {
		t.Fatalf("expected 2 LLM calls on ambiguous fallback, got %+v", ambResp.Trace.LLMCalls)
	}

	// 2. Analytics path with include_trace=true
	anaResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "How many threat pulses were added recently?",
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("analytics with trace failed: %v", err)
	}
	if anaResp.Trace == nil || anaResp.Trace.Classification == nil || anaResp.Trace.Analytics == nil {
		t.Fatalf("expected Classification and Analytics trace sections: %+v", anaResp.Trace)
	}
	if anaResp.Trace.Retrieval != nil {
		t.Fatalf("did not expect Retrieval trace section on analytics path: %+v", anaResp.Trace.Retrieval)
	}
	if anaResp.Trace.Analytics.QueryMethod != "ClickHouse.PulsesOverTime" || anaResp.Trace.Analytics.TotalResult != 215 || anaResp.Trace.Analytics.DeterministicFallbackUsed {
		t.Fatalf("unexpected analytics trace: %+v", anaResp.Trace.Analytics)
	}
	if anaResp.Trace.LLMCallCount != 1 || len(anaResp.Trace.LLMCalls) != 1 || anaResp.Trace.LLMCalls[0].Operation != "analytics_phrasing" || !strings.Contains(anaResp.Trace.LLMCalls[0].ContextPayload, "<analytics_numbers>") {
		t.Fatalf("unexpected analytics LLMCalls: %+v", anaResp.Trace.LLMCalls)
	}

	// 3. Mixed path with include_trace=true
	mixedResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "How many phishing attacks happened and explain their techniques?",
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("mixed with trace failed: %v", err)
	}
	if mixedResp.Trace == nil || mixedResp.Trace.Classification == nil {
		t.Fatalf("expected Classification trace on mixed path: %+v", mixedResp.Trace)
	}
	if mixedResp.Trace.Retrieval != nil || mixedResp.Trace.Analytics != nil {
		t.Fatalf("expected neither Retrieval nor Analytics on mixed path: %+v", mixedResp.Trace)
	}
	if mixedResp.Trace.Classification.SelectedPath != "mixed" || mixedResp.Trace.Classification.ClassificationSource != "deterministic" || mixedResp.Trace.LLMCallCount != 0 {
		t.Fatalf("unexpected deterministic mixed trace classification/LLMCalls: %+v", mixedResp.Trace)
	}
}

func TestNormalizeAskClassification_LookupVsCountRankAndMixed(t *testing.T) {
	cases := []struct {
		name     string
		question string
		raw      rawAskClassification
		want     string
		metric   string
	}{
		{
			name:     "unpunctuated which pulse mention malware misclassified by model as mixed",
			question: "which pulse mention malware",
			raw:      rawAskClassification{Intent: "mixed", Metric: "top_malware", MixedReason: "mentions keyword"},
			want:     "lookup",
		},
		{
			name:     "which pulses mention malware misclassified as count_or_rank",
			question: "Which pulses mention malware?",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "top_malware"},
			want:     "lookup",
		},
		{
			name:     "find phishing campaigns misclassified as mixed",
			question: "Find phishing campaigns",
			raw:      rawAskClassification{Intent: "mixed", Metric: "top_malware", MixedReason: "topic filter"},
			want:     "lookup",
		},
		{
			name:     "show pulses related to ransomware misclassified as mixed",
			question: "Show pulses related to ransomware",
			raw:      rawAskClassification{Intent: "mixed", MixedReason: "ransomware keyword"},
			want:     "lookup",
		},
		{
			name:     "explain CVE stays lookup even if model said mixed",
			question: "Explain CVE-2026-1234",
			raw:      rawAskClassification{Intent: "mixed", MixedReason: "specific CVE"},
			want:     "lookup",
		},
		{
			name:     "how many pulses mention malware stays count_or_rank",
			question: "How many pulses mention malware?",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "top_malware", Days: -1, Limit: 10},
			want:     "count_or_rank",
			metric:   "top_malware",
		},
		{
			name:     "count ransomware-related pulses stays count_or_rank",
			question: "Count ransomware-related pulses",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "top_malware", Days: -1, Limit: 10},
			want:     "count_or_rank",
			metric:   "top_malware",
		},
		{
			name:     "show top 10 malware campaigns stays count_or_rank",
			question: "Show the top 10 malware campaigns",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "top_malware", Days: -1, Limit: 10},
			want:     "count_or_rank",
			metric:   "top_malware",
		},
		{
			name:     "indicator type breakdown stays count_or_rank",
			question: "What is the indicator type breakdown?",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "indicator_types", Days: 30, Limit: 10},
			want:     "count_or_rank",
			metric:   "indicator_types",
		},
		{
			name:     "count plus explain techniques forces mixed",
			question: "How many ransomware attacks happened and explain their techniques?",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "top_malware", Days: -1, Limit: 10},
			want:     "mixed",
		},
		{
			name:     "how many pulses mention specific CVE forces mixed",
			question: "How many pulses mention CVE-2026-142748?",
			raw:      rawAskClassification{Intent: "count_or_rank", Metric: "pulses_over_time", Days: -1, Limit: 10},
			want:     "mixed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeAskClassification(tc.raw, tc.question, models.AIAskRequest{Question: tc.question}, nil, nil)
			if got.Intent != tc.want {
				t.Fatalf("question %q: expected intent=%q, got %q (metric=%q reason=%q)", tc.question, tc.want, got.Intent, got.Metric, got.MixedReason)
			}
			if tc.metric != "" && got.Metric != tc.metric {
				t.Fatalf("question %q: expected metric=%q, got %q", tc.question, tc.metric, got.Metric)
			}
		})
	}
}

func TestAskQuestion_WhichPulseMentionMalwareEndToEnd(t *testing.T) {
	retrievalCalls := 0
	analyticsCalls := 0

	analyticsStub := &fakeAnalyticsQueryForAI{
		pulsesOverTimeFn: func(_ context.Context, days int) ([]models.TimelinePoint, error) {
			analyticsCalls++
			return nil, nil
		},
		topMalwareFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			analyticsCalls++
			return nil, nil
		},
	}

	retStub := &fakeRetrievalClient{
		fn: func(_ context.Context, req clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
			retrievalCalls++
			return []clients.RetrievedPulse{
				{
					PulseID:   "pulse-malware-1",
					Name:      "LummaStealer Malware Distribution",
					Modified:  "2026-12-15T00:00:00Z",
					Snippet:   "Tracks LummaStealer malware dropper payloads and C2 infrastructure.",
					MatchedOn: []string{"name", "tags"},
					Tags:      []string{"malware", "lummastealer"},
				},
			}, nil
		},
	}

	llmStub := &fakeOllamaClient{
		fn: func(_ context.Context, systemPrompt, _ string, _ json.RawMessage) (string, error) {
			if strings.Contains(systemPrompt, "Classify a ThreatScope user question BEFORE retrieval") {
				// Replicate Ollama's prior misbehavior cleanly; Go's lookup guard MUST rescue it to lookup.
				return `{"intent":"mixed","metric":"top_malware","days":-1,"limit":50,"country":"","industry":"","mixed_reason":"requires keyword filtering"}`, nil
			}
			return `{"answer":"LummaStealer Malware Distribution tracks malware dropper payloads [1].","cited_sources":[1],"caveats":[]}`, nil
		},
	}

	svc := NewMultiProviderAIServiceWithAnalytics(
		&fakeQueryServiceForAI{},
		retStub,
		analyticsStub,
		[]AIProviderRegistration{
			{ID: AIProviderOllama, Label: AIProviderLabelOllama, Model: "qwen3.5:4b", Cloud: false, Client: llmStub},
		},
		30*time.Second,
		"10m",
		4096,
	)

	resp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "which pulse mention malware",
		Provider:     AIProviderOllama,
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("AskQuestion failed: %v", err)
	}
	if resp.Path != "retrieval" || retrievalCalls != 1 || analyticsCalls != 0 {
		t.Fatalf("expected retrieval path without analytics calls, got path=%q ret=%d ana=%d", resp.Path, retrievalCalls, analyticsCalls)
	}
	if len(resp.Sources) != 1 || resp.Sources[0].PulseID != "pulse-malware-1" || !resp.Sources[0].Cited {
		t.Fatalf("expected cited pulse source in response, got %+v", resp.Sources)
	}
	if resp.Trace == nil || resp.Trace.Classification == nil || resp.Trace.Classification.Intent != "lookup" || resp.Trace.Classification.ClassificationSource != "deterministic" || resp.Trace.LLMCallCount != 1 {
		t.Fatalf("expected deterministic lookup classification with 1 LLM call in trace, got %+v", resp.Trace)
	}

	// Informal ambiguous phrasing triggers LLM fallback where Go guard still rescues mixed -> lookup.
	fallbackResp, err := svc.AskQuestion(context.Background(), models.AIAskRequest{
		Question:     "can you check which pulses mention malware?",
		Provider:     AIProviderOllama,
		IncludeTrace: true,
	})
	if err != nil {
		t.Fatalf("fallback AskQuestion failed: %v", err)
	}
	if fallbackResp.Path != "retrieval" || retrievalCalls != 2 || analyticsCalls != 0 {
		t.Fatalf("expected retrieval path on rescued fallback, got path=%q ret=%d ana=%d", fallbackResp.Path, retrievalCalls, analyticsCalls)
	}
	if fallbackResp.Trace == nil || fallbackResp.Trace.Classification == nil || fallbackResp.Trace.Classification.ClassificationSource != "llm_fallback" || !fallbackResp.Trace.Classification.OverriddenByGuard || fallbackResp.Trace.LLMCallCount != 2 {
		t.Fatalf("expected llm_fallback overridden_by_guard=true with 2 LLM calls, got %+v", fallbackResp.Trace)
	}
}

type spyRetrievalClient struct {
	inner clients.RetrievalClient
	calls *int
}

func (s *spyRetrievalClient) RetrievePulses(ctx context.Context, req clients.RetrievalQueryRequest) ([]clients.RetrievedPulse, error) {
	*s.calls++
	return s.inner.RetrievePulses(ctx, req)
}

func (s *spyRetrievalClient) RetrievePulsesWithMeta(ctx context.Context, req clients.RetrievalQueryRequest) (clients.RetrievalTraceResult, error) {
	*s.calls++
	if tr, ok := s.inner.(clients.RetrievalTracer); ok {
		return tr.RetrievePulsesWithMeta(ctx, req)
	}
	hits, err := s.inner.RetrievePulses(ctx, req)
	return clients.RetrievalTraceResult{TotalCandidates: len(hits), Hits: hits}, err
}

func TestLiveProviders_AskQuestionClassificationExamples(t *testing.T) {
	if os.Getenv("THREATSCOPE_LIVE_AI_TEST") != "1" {
		t.Skip("set THREATSCOPE_LIVE_AI_TEST=1 to run live Ollama + NVIDIA classification tests")
	}

	ollamaURL := strings.TrimSpace(os.Getenv("OLLAMA_URL"))
	if ollamaURL == "" {
		ollamaURL = "http://127.0.0.1:11434"
	}
	ollamaModel := strings.TrimSpace(os.Getenv("OLLAMA_MODEL"))
	if ollamaModel == "" {
		ollamaModel = "qwen3.5:4b"
	}
	ollamaClient, err := clients.NewHTTPOllamaClient(ollamaURL, ollamaModel, 120*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient failed: %v", err)
	}

	onlyProvider := strings.ToLower(strings.TrimSpace(os.Getenv("THREATSCOPE_LIVE_PROVIDER")))

	var providers []AIProviderRegistration
	if onlyProvider == "" || onlyProvider == AIProviderOllama {
		providers = append(providers, AIProviderRegistration{
			ID: AIProviderOllama, Label: AIProviderLabelOllama, Model: ollamaModel, Cloud: false, Client: ollamaClient,
		})
	}

	nvidiaKey := strings.TrimSpace(os.Getenv("NVIDIA_API_KEY"))
	nvidiaModel := strings.TrimSpace(os.Getenv("NVIDIA_MODEL"))
	nvidiaURL := strings.TrimSpace(os.Getenv("NVIDIA_BASE_URL"))
	if nvidiaURL == "" {
		nvidiaURL = "https://integrate.api.nvidia.com/v1"
	}
	if (onlyProvider == "" || onlyProvider == AIProviderNVIDIA) && nvidiaKey != "" && nvidiaModel != "" {
		nvClient, err := clients.NewHTTPOpenAICompatClient(clients.OpenAICompatConfig{
			Provider:        AIProviderNVIDIA,
			BaseURL:         nvidiaURL,
			APIKey:          nvidiaKey,
			Model:           nvidiaModel,
			Timeout:         45 * time.Second,
			MaxRetries:      3,
			DisableThinking: true,
		})
		if err != nil {
			t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
		}
		providers = append(providers, AIProviderRegistration{
			ID: AIProviderNVIDIA, Label: AIProviderLabelNVIDIA, Model: nvidiaModel, Cloud: true, Client: nvClient,
		})
	} else if onlyProvider == AIProviderNVIDIA {
		t.Skip("NVIDIA_API_KEY or NVIDIA_MODEL missing; skipping NVIDIA live provider assertions")
	}

	retURL := strings.TrimSpace(os.Getenv("RETRIEVAL_URL"))
	if retURL == "" {
		retURL = "http://127.0.0.1:8090"
	}
	realRet, err := clients.NewHTTPRetrievalClient(retURL, 10*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient failed: %v", err)
	}

	retCalls := 0
	anaCalls := 0
	spyRet := &spyRetrievalClient{inner: realRet, calls: &retCalls}
	spyAna := &fakeAnalyticsQueryForAI{
		pulsesOverTimeFn: func(_ context.Context, days int) ([]models.TimelinePoint, error) {
			anaCalls++
			return []models.TimelinePoint{{Date: "2026-12-17", Count: 12}, {Date: "2026-12-18", Count: 8}}, nil
		},
		indicatorTypesFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			anaCalls++
			return []models.CategoryCount{{Name: "IPv4", Count: 50}, {Name: "domain", Count: 25}}, nil
		},
		topMalwareFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			anaCalls++
			return []models.CategoryCount{{Name: "Cobalt Strike", Count: 14}, {Name: "LummaStealer", Count: 9}}, nil
		},
		topCountriesFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			anaCalls++
			return []models.CategoryCount{{Name: "United States", Count: 15}}, nil
		},
		topIndustriesFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			anaCalls++
			return []models.CategoryCount{{Name: "Technology", Count: 11}}, nil
		},
	}

	svc := NewMultiProviderAIServiceWithAnalytics(
		&fakeQueryServiceForAI{},
		spyRet,
		spyAna,
		providers,
		120*time.Second,
		"10m",
		4096,
	)

	examples := []struct {
		question         string
		wantIntent       string
		wantFinalPathSet []string
		wantRetrieval    bool
		wantAnalytics    bool
	}{
		{"which pulse mention malware", "lookup", []string{"retrieval", "no_results"}, true, false},
		{"Which pulses mention malware?", "lookup", []string{"retrieval", "no_results"}, true, false},
		{"Find phishing campaigns", "lookup", []string{"retrieval", "no_results"}, true, false},
		{"Show pulses related to ransomware", "lookup", []string{"retrieval", "no_results"}, true, false},
		{"Explain CVE-2026-1234", "lookup", []string{"retrieval", "no_results"}, true, false},
		{"How many pulses mention malware?", "count_or_rank", []string{"analytics"}, false, true},
		{"Count ransomware-related pulses", "count_or_rank", []string{"analytics"}, false, true},
		{"Show the top 10 malware campaigns", "count_or_rank", []string{"analytics"}, false, true},
		{"How many ransomware attacks happened and explain their techniques?", "mixed", []string{"mixed"}, false, false},
		{"Are phishing kits targeting Microsoft logins right now?", "lookup", []string{"retrieval", "no_results"}, true, false},
	}

	for _, p := range providers {
		for _, ex := range examples {
			retBefore := retCalls
			anaBefore := anaCalls

			resp, callErr := svc.AskQuestion(context.Background(), models.AIAskRequest{
				Question:     ex.question,
				Provider:     p.ID,
				IncludeTrace: true,
			})
			if p.Cloud {
				time.Sleep(1500 * time.Millisecond)
			}
			if callErr != nil {
				t.Errorf("[%s] %q failed: %v", p.ID, ex.question, callErr)
				continue
			}

			usedRet := retCalls > retBefore
			usedAna := anaCalls > anaBefore
			clsSource := ""
			normIntent := ""
			normMetric := ""
			overridden := false
			llmCalls := 0
			var timings models.AIAskTraceTimings
			if resp.Trace != nil {
				llmCalls = resp.Trace.LLMCallCount
				timings = resp.Trace.Timings
				if resp.Trace.Classification != nil {
					clsSource = resp.Trace.Classification.ClassificationSource
					normIntent = resp.Trace.Classification.Intent
					normMetric = resp.Trace.Classification.Metric
					overridden = resp.Trace.Classification.OverriddenByGuard
				}
			}

			t.Logf("PROVIDER=%s | QUESTION=%q | CLS_SOURCE=%s | INTENT=%s(metric=%s,override=%v) | FINAL_PATH=%s | LLM_CALLS=%d | TOTAL_MS=%d | API_MS=%d | GO_MS=%d | CLS_MS=%d | RET_MS=%d | CH_MS=%d | PROMPT_MS=%d | PARSE_MS=%d | RETRY_WAIT_MS=%d | RET=%v | CH=%v",
				p.ID, ex.question, clsSource, normIntent, normMetric, overridden, resp.Path, llmCalls,
				timings.TotalDurationMs, timings.ExternalLLMAPIWaitMs, timings.GoRequestProcessingMs,
				timings.ClassificationMs, timings.RetrievalMs, timings.ClickHouseQueryMs,
				timings.PromptConstructionMs, timings.ParseAndValidationMs, timings.RetryBackoffWaitMs,
				usedRet, usedAna)

			if normIntent != ex.wantIntent {
				t.Errorf("[%s] %q: expected normalized intent=%q, got %q", p.ID, ex.question, ex.wantIntent, normIntent)
			}
			pathOK := false
			for _, wp := range ex.wantFinalPathSet {
				if resp.Path == wp {
					pathOK = true
					break
				}
			}
			if !pathOK {
				t.Errorf("[%s] %q: expected final path in %v, got %q", p.ID, ex.question, ex.wantFinalPathSet, resp.Path)
			}
			if usedRet != ex.wantRetrieval {
				t.Errorf("[%s] %q: expected retrievalCalled=%v, got %v", p.ID, ex.question, ex.wantRetrieval, usedRet)
			}
			if usedAna != ex.wantAnalytics {
				t.Errorf("[%s] %q: expected clickhouseCalled=%v, got %v", p.ID, ex.question, ex.wantAnalytics, usedAna)
			}
		}
	}
}
