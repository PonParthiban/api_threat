package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

type fakePulseClient struct {
	pages         map[string][]byte
	errs          map[string]error
	calls         []string
	modifiedSince []*time.Time
	lastDeadline  time.Time
	hasDeadline   bool
}

func (f *fakePulseClient) GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error) {
	return f.GetPulsesPageSince(ctx, pageURL, nil)
}

func (f *fakePulseClient) GetPulsesPageSince(ctx context.Context, pageURL string, modifiedSince *time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.lastDeadline, f.hasDeadline = ctx.Deadline()
	f.calls = append(f.calls, pageURL)
	f.modifiedSince = append(f.modifiedSince, modifiedSince)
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
	saved    []string
	fail     map[string]error
	outcomes map[string]repository.PulseSaveOutcome
	onTry    func(pulseID string)
}

func (f *fakePulseRepo) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error {
	_, err := f.SavePulseWithResult(ctx, pulse)
	return err
}

func (f *fakePulseRepo) SavePulseWithResult(ctx context.Context, pulse models.Pulse) (repository.PulseSaveResult, error) {
	if f.onTry != nil {
		f.onTry(pulse.ID)
	}
	if err := ctx.Err(); err != nil {
		return repository.PulseSaveResult{}, err
	}
	if err, ok := f.fail[pulse.ID]; ok {
		return repository.PulseSaveResult{}, err
	}
	f.saved = append(f.saved, pulse.ID)

	outcome := repository.PulseInserted
	if o, ok := f.outcomes[pulse.ID]; ok {
		outcome = o
	}
	return repository.PulseSaveResult{
		Outcome:             outcome,
		IndicatorsProcessed: len(pulse.Indicators),
	}, nil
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

func TestCollectPulses_DeduplicatesAndUpdatesAcrossPages(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 4, strPtr(page2),
				models.Pulse{ID: "p1", Name: "Pulse 1", Modified: "2026-01-02T00:00:00Z", Indicators: []models.Indicator{{ID: 1}}},
				models.Pulse{ID: "p2", Name: "Pulse 2", Modified: "2026-01-02T00:00:00Z"},
			),
			page2: mustMarshalPage(t, 4, nil,
				// Exact duplicate of p1 -> deduplicated in-run.
				models.Pulse{ID: "p1", Name: "Pulse 1", Modified: "2026-01-02T00:00:00Z", Indicators: []models.Indicator{{ID: 1}}},
				// Stale version of p1 -> deduplicated in-run.
				models.Pulse{ID: "p1", Name: "Pulse 1", Modified: "2026-01-01T00:00:00Z"},
				// Newer version of p2 -> sent to repository as update.
				models.Pulse{ID: "p2", Name: "Pulse 2 Updated", Modified: "2026-01-03T00:00:00Z", Indicators: []models.Indicator{{ID: 2}}},
			),
		},
	}

	callCount := 0
	repo := &fakePulseRepo{
		onTry: func(pulseID string) {
			callCount++
		},
	}
	// Make second save of p2 report PulseUpdated.
	svc := NewPulseService(client, &outcomeSequenceRepo{
		inner: repo,
		outcomes: []repository.PulseSaveOutcome{
			repository.PulseInserted, // p1
			repository.PulseInserted, // p2
			repository.PulseUpdated,  // p2 newer
		},
	})

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{})
	if err != nil {
		t.Fatalf("CollectPulses failed: %v", err)
	}
	if callCount != 3 {
		t.Fatalf("expected 3 repository calls (2 skipped in-run), got %d", callCount)
	}
	if summary.PulsesInserted != 2 || summary.PulsesUpdated != 1 || summary.PulsesDeduplicated != 2 || summary.PulsesSaved != 3 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestCollectPulses_UnchangedPulseDoesNotTriggerCallback(t *testing.T) {
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 1, nil, models.Pulse{ID: "p1", Modified: "2026-01-01T00:00:00Z"}),
		},
	}
	repo := &fakePulseRepo{
		outcomes: map[string]repository.PulseSaveOutcome{"p1": repository.PulseUnchanged},
	}
	svc := NewPulseService(client, repo)

	callbacks := 0
	summary, err := svc.CollectPulses(context.Background(), CollectOptions{
		OnPulseSaved: func(p models.Pulse) { callbacks++ },
	})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if summary.PulsesUnchanged != 1 || summary.PulsesSaved != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if callbacks != 0 {
		t.Fatalf("expected 0 OnPulseSaved callbacks for unchanged pulse, got %d", callbacks)
	}
}

type outcomeSequenceRepo struct {
	inner    *fakePulseRepo
	outcomes []repository.PulseSaveOutcome
	idx      int
}

func (r *outcomeSequenceRepo) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error {
	_, err := r.SavePulseWithResult(ctx, pulse)
	return err
}

func (r *outcomeSequenceRepo) SavePulseWithResult(ctx context.Context, pulse models.Pulse) (repository.PulseSaveResult, error) {
	res, err := r.inner.SavePulseWithResult(ctx, pulse)
	if err != nil {
		return res, err
	}
	if r.idx < len(r.outcomes) {
		res.Outcome = r.outcomes[r.idx]
		r.idx++
	}
	return res, nil
}

type fakeCheckpointRepo struct {
	cp        *repository.Checkpoint
	saveCalls int
}

func (f *fakeCheckpointRepo) GetCheckpoint(ctx context.Context, source string) (*repository.Checkpoint, error) {
	if f.cp == nil {
		return nil, nil
	}
	cpCopy := *f.cp
	return &cpCopy, nil
}

func (f *fakeCheckpointRepo) SaveCheckpoint(ctx context.Context, cp repository.Checkpoint) error {
	f.saveCalls++
	cpCopy := cp
	f.cp = &cpCopy
	return nil
}

func TestCollectPulses_InRunDeduplicationDetectsIndicatorChangeWithSameModified(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 2, strPtr(page2),
				models.Pulse{ID: "p1", Name: "P1", Modified: "2026-01-02T00:00:00Z", Indicators: []models.Indicator{{ID: 1, Indicator: "1.1.1.1", IsActive: 1}}},
			),
			page2: mustMarshalPage(t, 2, nil,
				// Same modified & metadata, but indicator changed -> must NOT be skipped in-run.
				models.Pulse{ID: "p1", Name: "P1", Modified: "2026-01-02T00:00:00Z", Indicators: []models.Indicator{{ID: 1, Indicator: "1.1.1.1", IsActive: 0}}},
			),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	summary, err := svc.CollectPulses(context.Background(), CollectOptions{})
	if err != nil {
		t.Fatalf("CollectPulses failed: %v", err)
	}
	if summary.PulsesDeduplicated != 0 || len(repo.saved) != 2 {
		t.Fatalf("expected changed indicators with same modified to reach repo, got dedup=%d saved=%v", summary.PulsesDeduplicated, repo.saved)
	}
}

func TestCollectWithCheckpoint_LifecycleAndGuards(t *testing.T) {
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 1, nil, models.Pulse{ID: "p1", Modified: "2026-12-16T07:00:00Z"}),
		},
	}
	repo := &fakePulseRepo{}
	cpRepo := &fakeCheckpointRepo{}
	svc := NewPulseService(client, repo)

	// 1. Initial full run (no checkpoint): uses InitialRunTimeout, ModifiedSince == nil, saves checkpoint.
	summary1, err := svc.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
		SoftDeleteEnabled: false,
	})
	if err != nil {
		t.Fatalf("initial CollectWithCheckpoint failed: %v", err)
	}
	if !summary1.CheckpointUpdated || cpRepo.saveCalls != 1 || cpRepo.cp == nil {
		t.Fatalf("expected checkpoint saved after initial run, summary=%+v cp=%+v", summary1, cpRepo.cp)
	}
	if client.modifiedSince[0] != nil {
		t.Fatalf("expected nil modifiedSince on initial run, got %v", client.modifiedSince[0])
	}
	if !client.hasDeadline || time.Until(client.lastDeadline) < 15*time.Minute {
		t.Fatalf("expected InitialRunTimeout (~20m) on initial run, got deadline=%v", client.lastDeadline)
	}

	// 2. Subsequent incremental run: queries with cp - overlap and uses RunTimeout.
	savedCPTime := cpRepo.cp.LastModifiedSince
	summary2, err := svc.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
		SoftDeleteEnabled: false,
	})
	if err != nil {
		t.Fatalf("incremental CollectWithCheckpoint failed: %v", err)
	}
	if !summary2.CheckpointUpdated || cpRepo.saveCalls != 2 {
		t.Fatalf("expected checkpoint updated on incremental run, summary=%+v saveCalls=%d", summary2, cpRepo.saveCalls)
	}
	wantSince := savedCPTime.Add(-5 * time.Minute)
	if client.modifiedSince[1] == nil || !client.modifiedSince[1].Equal(wantSince) {
		t.Fatalf("expected modifiedSince=%v, got %v", wantSince, client.modifiedSince[1])
	}
	if time.Until(client.lastDeadline) > 3*time.Minute {
		t.Fatalf("expected RunTimeout (~2m) on incremental run, got deadline=%v", client.lastDeadline)
	}

	// 3. Enabling SoftDeleteEnabled after previous checkpoint triggers a full backfill (ModifiedSince == nil).
	summary3, err := svc.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
		SoftDeleteEnabled: true,
	})
	if err != nil {
		t.Fatalf("soft-delete transition CollectWithCheckpoint failed: %v", err)
	}
	if !summary3.CheckpointUpdated || !cpRepo.cp.SoftDeleteEnabled {
		t.Fatalf("expected checkpoint updated with SoftDeleteEnabled=true, cp=%+v", cpRepo.cp)
	}
	if client.modifiedSince[2] != nil {
		t.Fatalf("expected nil modifiedSince during soft-delete transition full run, got %v", client.modifiedSince[2])
	}

	// 4. Capped run (StoppedEarly) must NOT advance checkpoint.
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	clientCapped := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 2, strPtr(page2), models.Pulse{ID: "p1"}),
		},
	}
	svcCapped := NewPulseService(clientCapped, repo)
	prevSaves := cpRepo.saveCalls
	summaryCapped, err := svcCapped.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		SoftDeleteEnabled: true,
		CollectOptions:    CollectOptions{MaxPages: 1},
	})
	if err != nil {
		t.Fatalf("expected nil error on MaxPages stop, got %v", err)
	}
	if !summaryCapped.StoppedEarly || summaryCapped.CheckpointUpdated || cpRepo.saveCalls != prevSaves {
		t.Fatalf("capped run must not advance checkpoint: summary=%+v saveCalls=%d", summaryCapped, cpRepo.saveCalls)
	}

	// 5. Partial pulse save failure must NOT advance checkpoint.
	repoFail := &fakePulseRepo{fail: map[string]error{"p1": errors.New("db error")}}
	svcFail := NewPulseService(client, repoFail)
	summaryFail, err := svcFail.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		SoftDeleteEnabled: true,
	})
	if err != nil {
		t.Fatalf("expected nil collectErr with pulse-level failure, got %v", err)
	}
	if summaryFail.PulsesFailed != 1 || summaryFail.CheckpointUpdated || cpRepo.saveCalls != prevSaves {
		t.Fatalf("run with failed pulse must not advance checkpoint: summary=%+v saveCalls=%d", summaryFail, cpRepo.saveCalls)
	}
}

func TestCollectWithCheckpoint_InitialLookbackDays(t *testing.T) {
	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 1, nil, models.Pulse{ID: "p1", Modified: "2026-12-16T07:00:00Z"}),
		},
	}
	repo := &fakePulseRepo{}
	cpRepo := &fakeCheckpointRepo{}
	svc := NewPulseService(client, repo)

	before := time.Now().UTC()
	summary, err := svc.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		Overlap:             5 * time.Minute,
		InitialRunTimeout:   20 * time.Minute,
		RunTimeout:          2 * time.Minute,
		InitialLookbackDays: 7,
	})
	after := time.Now().UTC()

	if err != nil {
		t.Fatalf("CollectWithCheckpoint failed: %v", err)
	}
	if !summary.CheckpointUpdated || cpRepo.saveCalls != 1 {
		t.Fatalf("expected checkpoint updated after initial lookback run, summary=%+v", summary)
	}
	if len(client.modifiedSince) != 1 || client.modifiedSince[0] == nil {
		t.Fatalf("expected non-nil modifiedSince when InitialLookbackDays=7, got %+v", client.modifiedSince)
	}
	gotSince := *client.modifiedSince[0]
	minExpected := before.Add(-7 * 24 * time.Hour)
	maxExpected := after.Add(-7 * 24 * time.Hour)
	if gotSince.Before(minExpected) || gotSince.After(maxExpected) {
		t.Fatalf("modifiedSince=%v out of expected range [%v, %v]", gotSince, minExpected, maxExpected)
	}
	if !client.hasDeadline || time.Until(client.lastDeadline) < 15*time.Minute {
		t.Fatalf("expected InitialRunTimeout (~20m) for initial lookback run, got deadline=%v", client.lastDeadline)
	}

	// Once checkpoint exists, InitialLookbackDays is ignored in favor of checkpoint - overlap.
	savedCP := cpRepo.cp.LastModifiedSince
	if _, err := svc.CollectWithCheckpoint(context.Background(), cpRepo, CheckpointCollectOptions{
		Overlap:             5 * time.Minute,
		InitialRunTimeout:   20 * time.Minute,
		RunTimeout:          2 * time.Minute,
		InitialLookbackDays: 7,
	}); err != nil {
		t.Fatalf("second CollectWithCheckpoint failed: %v", err)
	}
	wantNext := savedCP.Add(-5 * time.Minute)
	if client.modifiedSince[1] == nil || !client.modifiedSince[1].Equal(wantNext) {
		t.Fatalf("expected second run modifiedSince=%v, got %v", wantNext, client.modifiedSince[1])
	}

	// Capped initial lookback run must NOT advance checkpoint.
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	cappedClient := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 2, strPtr(page2), models.Pulse{ID: "p1"}),
		},
	}
	freshCP := &fakeCheckpointRepo{}
	cappedSvc := NewPulseService(cappedClient, repo)
	cappedSummary, err := cappedSvc.CollectWithCheckpoint(context.Background(), freshCP, CheckpointCollectOptions{
		InitialRunTimeout:   20 * time.Minute,
		RunTimeout:          2 * time.Minute,
		InitialLookbackDays: 7,
		CollectOptions:      CollectOptions{MaxPages: 1},
	})
	if err != nil {
		t.Fatalf("expected nil error on capped lookback run, got %v", err)
	}
	if !cappedSummary.StoppedEarly || cappedSummary.CheckpointUpdated || freshCP.saveCalls != 0 {
		t.Fatalf("capped initial lookback run must not advance checkpoint: summary=%+v saveCalls=%d", cappedSummary, freshCP.saveCalls)
	}
}

func TestCollectPulses_LogsPageNumberAndElapsed(t *testing.T) {
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	client := &fakePulseClient{
		pages: map[string][]byte{
			"":    mustMarshalPage(t, 2, strPtr(page2), models.Pulse{ID: "p1"}),
			page2: mustMarshalPage(t, 2, nil, models.Pulse{ID: "p2"}),
		},
	}
	repo := &fakePulseRepo{}
	svc := NewPulseService(client, repo)

	var logBuf bytes.Buffer
	origWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origWriter)

	if _, err := svc.CollectPulses(context.Background(), CollectOptions{}); err != nil {
		t.Fatalf("CollectPulses failed: %v", err)
	}

	logged := logBuf.String()
	if !strings.Contains(logged, "Completed page 1 (1 pulses) in ") || !strings.Contains(logged, "Completed page 2 (1 pulses) in ") {
		t.Fatalf("expected per-page elapsed logs for pages 1 and 2, got %q", logged)
	}
}

type fakeBackfillPulseRepo struct {
	fakePulseRepo
	minModified      *time.Time
	pendingCount     int
	unbackfilledIDs  []string
	unbackfilledCnt  int
	backfillErr      error
	listUnbackfilled int
}

func (f *fakeBackfillPulseRepo) GetPendingMetadataBackfill(ctx context.Context) (*time.Time, int, error) {
	if f.backfillErr != nil {
		return nil, 0, f.backfillErr
	}
	return f.minModified, f.pendingCount, nil
}

func (f *fakeBackfillPulseRepo) ListUnbackfilledPulses(ctx context.Context, limit int) ([]string, int, error) {
	f.listUnbackfilled++
	return f.unbackfilledIDs, f.unbackfilledCnt, nil
}

func TestCollectWithCheckpoint_MetadataBackfillAndFailureGuards(t *testing.T) {
	oldest := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	cpTime := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)

	client := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 1, nil, models.Pulse{ID: "p1", Modified: "2026-01-10T01:00:00Z"}),
		},
	}

	// 1. Failed / interrupted / capped backfill must NOT mark MetadataBackfilled complete.
	cpRepoFail := &fakeCheckpointRepo{
		cp: &repository.Checkpoint{
			Source:             repository.DefaultCheckpointSource,
			LastModifiedSince:  cpTime,
			MetadataBackfilled: false,
		},
	}
	backfillFailRepo := &fakeBackfillPulseRepo{
		fakePulseRepo: fakePulseRepo{fail: map[string]error{"p1": errors.New("db outage")}},
		minModified:   &oldest,
		pendingCount:  2,
	}
	svcFail := NewPulseService(client, backfillFailRepo)
	sumFail, err := svcFail.CollectWithCheckpoint(context.Background(), cpRepoFail, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("expected nil collectErr with pulse failure, got %v", err)
	}
	if sumFail.CheckpointUpdated || cpRepoFail.cp.MetadataBackfilled || cpRepoFail.saveCalls != 0 {
		t.Fatalf("failed backfill must NOT mark checkpoint complete: sum=%+v cp=%+v", sumFail, cpRepoFail.cp)
	}

	// Capped backfill (MaxPages) also must NOT mark MetadataBackfilled complete.
	page2 := "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"
	cappedClient := &fakePulseClient{
		pages: map[string][]byte{
			"": mustMarshalPage(t, 2, strPtr(page2), models.Pulse{ID: "p1"}),
		},
	}
	backfillOKRepo := &fakeBackfillPulseRepo{
		minModified:     &oldest,
		pendingCount:    2,
		unbackfilledIDs: []string{"p-deleted-upstream"},
		unbackfilledCnt: 1,
	}
	svcCapped := NewPulseService(cappedClient, backfillOKRepo)
	sumCapped, err := svcCapped.CollectWithCheckpoint(context.Background(), cpRepoFail, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
		CollectOptions:    CollectOptions{MaxPages: 1},
	})
	if err != nil {
		t.Fatalf("expected nil error on capped backfill, got %v", err)
	}
	if !sumCapped.StoppedEarly || sumCapped.CheckpointUpdated || cpRepoFail.cp.MetadataBackfilled {
		t.Fatalf("capped backfill must NOT mark checkpoint complete: sum=%+v cp=%+v", sumCapped, cpRepoFail.cp)
	}

	// 2. Successful uncapped backfill uses modified_since = oldest - overlap,
	// reports any unbackfilled pulses, and marks MetadataBackfilled = true.
	client.modifiedSince = nil
	svcOK := NewPulseService(client, backfillOKRepo)
	sumOK, err := svcOK.CollectWithCheckpoint(context.Background(), cpRepoFail, CheckpointCollectOptions{
		Overlap:           5 * time.Minute,
		InitialRunTimeout: 20 * time.Minute,
		RunTimeout:        2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("successful backfill failed: %v", err)
	}
	wantSince := oldest.Add(-5 * time.Minute)
	if len(client.modifiedSince) != 1 || client.modifiedSince[0] == nil || !client.modifiedSince[0].Equal(wantSince) {
		t.Fatalf("expected backfill modified_since=%v (oldest - overlap), got %+v", wantSince, client.modifiedSince)
	}
	if !sumOK.CheckpointUpdated || !cpRepoFail.cp.MetadataBackfilled {
		t.Fatalf("expected checkpoint updated with MetadataBackfilled=true, sum=%+v cp=%+v", sumOK, cpRepoFail.cp)
	}
	if sumOK.MetadataUnbackfilledCount != 1 || len(sumOK.MetadataUnbackfilledIDs) != 1 || sumOK.MetadataUnbackfilledIDs[0] != "p-deleted-upstream" {
		t.Fatalf("expected unbackfilled pulses reported in summary, got %+v", sumOK)
	}
}
