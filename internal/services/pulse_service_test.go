package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"testing"

	"alienvault-collector/internal/models"
)

type fakePulseClient struct {
	pages map[string][]byte
	errs  map[string]error
	calls []string
}

func (f *fakePulseClient) GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.calls = append(f.calls, pageURL)
	if err, ok := f.errs[pageURL]; ok {
		return nil, err
	}
	data, ok := f.pages[pageURL]
	if !ok {
		return nil, errors.New("unexpected page URL: " + pageURL)
	}
	return data, nil
}

type fakePulseRepo struct {
	saved []string
	fail  map[string]error
	onTry func(pulseID string)
}

func (f *fakePulseRepo) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error {
	if f.onTry != nil {
		f.onTry(pulse.ID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err, ok := f.fail[pulse.ID]; ok {
		return err
	}
	f.saved = append(f.saved, pulse.ID)
	return nil
}

func mustMarshalPage(t *testing.T, count int, next *string, pulses ...models.Pulse) []byte {
	t.Helper()
	resp := models.APIResponse{
		Count:   count,
		Next:    next,
		Results: pulses,
	}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal page: %v", err)
	}
	return b
}

func strPtr(s string) *string { return &s }

func TestCollectPulses_MultiPagePagination(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=2&page=2"
	page3 := "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=2&page=3"

	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 5, strPtr(page2),
				models.Pulse{ID: "p1", Name: "Pulse 1", Indicators: []models.Indicator{{ID: 1}, {ID: 2}}},
				models.Pulse{ID: "p2", Name: "Pulse 2", Indicators: []models.Indicator{{ID: 3}}},
			),
			page2: mustMarshalPage(t, 5, strPtr(page3),
				models.Pulse{ID: "p3", Name: "Pulse 3", Indicators: []models.Indicator{{ID: 4}, {ID: 5}, {ID: 6}}},
				models.Pulse{ID: "p4", Name: "Pulse 4"},
			),
			page3: mustMarshalPage(t, 5, nil,
				models.Pulse{ID: "p5", Name: "Pulse 5", Indicators: []models.Indicator{{ID: 7}}},
			),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	var callbackCount int
	summary, err := svc.CollectPulses(context.Background(), CollectOptions{
		OnPulseSaved: func(p models.Pulse) { callbackCount++ },
	})
	if err != nil {
		t.Fatalf("CollectPulses failed: %v", err)
	}

	if summary.TotalAvailable != 5 || summary.PagesFetched != 3 || summary.PulsesFetched != 5 || summary.PulsesSaved != 5 || summary.PulsesFailed != 0 || summary.IndicatorsSaved != 7 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if callbackCount != 5 {
		t.Fatalf("expected 5 OnPulseSaved callbacks, got %d", callbackCount)
	}
	if len(repo.saved) != 5 {
		t.Fatalf("expected 5 saved pulses, got %v", repo.saved)
	}
}

func TestCollectPulses_EmptyNextStringStopsCleanly(t *testing.T) {
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 1, strPtr("   "), models.Pulse{ID: "p1"}),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if summary.PagesFetched != 1 || summary.PulsesSaved != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestCollectPulses_DetectsPaginationCycle(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	client := &fakePulseClient{
		pages: map[string][]byte{
			"":    mustMarshalPage(t, 10, strPtr(page2), models.Pulse{ID: "p1"}),
			page2: mustMarshalPage(t, 10, strPtr(page2), models.Pulse{ID: "p2"}),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{})
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected pagination cycle error, got %v", err)
	}
	if summary.PagesFetched != 2 || summary.PulsesSaved != 2 {
		t.Fatalf("expected pages 1 and 2 processed before cycle error, got %+v", summary)
	}
}

func TestCollectPulses_RespectsMaxPages(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	page3 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=3"
	client := &fakePulseClient{
		pages: map[string][]byte{
			"":    mustMarshalPage(t, 3, strPtr(page2), models.Pulse{ID: "p1"}),
			page2: mustMarshalPage(t, 3, strPtr(page3), models.Pulse{ID: "p2"}),
			page3: mustMarshalPage(t, 3, nil, models.Pulse{ID: "p3"}),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	var logBuf bytes.Buffer
	origWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origWriter)

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{MaxPages: 2})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if summary.PagesFetched != 2 || summary.PulsesSaved != 2 {
		t.Fatalf("expected 2 pages fetched and saved, got %+v", summary)
	}
	if !strings.Contains(logBuf.String(), "Stopping collection early") || !strings.Contains(logBuf.String(), "max pages limit (2)") {
		t.Fatalf("expected early-stop log message, got %q", logBuf.String())
	}

	// Natural completion on the MaxPages-th page (next == nil) should not log early stop.
	logBuf.Reset()
	summary, err = svc.CollectPulses(context.Background(), CollectOptions{MaxPages: 3})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if summary.PagesFetched != 3 {
		t.Fatalf("expected 3 pages fetched, got %d", summary.PagesFetched)
	}
	if strings.Contains(logBuf.String(), "Stopping collection early") {
		t.Fatalf("did not expect early-stop log on final page, got %q", logBuf.String())
	}
}

func TestCollectPulses_ContinuesOnSinglePulseErrorAndStopsOnCancel(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := &fakePulseClient{
		pages: map[string][]byte{
			"":    mustMarshalPage(t, 3, strPtr(page2), models.Pulse{ID: "p1"}, models.Pulse{ID: "p2"}),
			page2: mustMarshalPage(t, 3, nil, models.Pulse{ID: "p3"}, models.Pulse{ID: "p4"}),
		},
	}
	repo := &fakePulseRepo{
		fail: map[string]error{"p1": errors.New("db constraint error")},
		onTry: func(pulseID string) {
			if pulseID == "p3" {
				// Cancel parent context during page 2 saving.
				cancel()
			}
		},
	}
	svc := NewPulseService(client, repo)

	summary, err := svc.CollectPulses(ctx, CollectOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if summary.PulsesFailed != 1 || summary.PulsesSaved != 1 {
		t.Fatalf("expected 1 failed (p1) and 1 saved (p2) before cancel on p3, got %+v", summary)
	}
	if len(repo.saved) != 1 || repo.saved[0] != "p2" {
		t.Fatalf("expected only p2 saved, got %v", repo.saved)
	}
}

func TestCollectPulses_Page2FetchErrorReturnsPartialSummary(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	fetchErr := errors.New("upstream 502")
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 2, strPtr(page2), models.Pulse{ID: "p1"}),
		},
		errs: map[string]error{
			page2: fetchErr,
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{})
	if !errors.Is(err, fetchErr) {
		t.Fatalf("expected wrapped fetch error, got %v", err)
	}
	if summary.PagesFetched != 1 || summary.PulsesSaved != 1 {
		t.Fatalf("expected page 1 progress preserved in summary, got %+v", summary)
	}
}
