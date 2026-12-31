package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/scheduler"
)

type stubStatusRepo struct {
	rec         *repository.CollectionStatusRecord
	markCalls   int
	resultCalls []repository.CollectionStatusRecord
}

func (s *stubStatusRepo) GetCollectionStatus(ctx context.Context, source string) (*repository.CollectionStatusRecord, error) {
	return s.rec, nil
}

func (s *stubStatusRepo) MarkCollectionRunning(ctx context.Context, source string, startedAt time.Time) error {
	s.markCalls++
	return nil
}

func (s *stubStatusRepo) RecordCollectionResult(ctx context.Context, rec repository.CollectionStatusRecord) error {
	s.resultCalls = append(s.resultCalls, rec)
	cp := rec
	if rec.LastStatus != repository.CollectionStatusOK && s.rec != nil {
		cp.LastSuccessAt = s.rec.LastSuccessAt
	}
	s.rec = &cp
	return nil
}

type stubCheckpointRepo struct {
	cp *repository.Checkpoint
}

func (c *stubCheckpointRepo) GetCheckpoint(ctx context.Context, source string) (*repository.Checkpoint, error) {
	return c.cp, nil
}

func (c *stubCheckpointRepo) SaveCheckpoint(ctx context.Context, cp repository.Checkpoint) error {
	copyCP := cp
	c.cp = &copyCP
	return nil
}

type stubPulseClient struct {
	pages map[string][]byte
	err   error
}

func (p *stubPulseClient) GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.pages[pageURL], nil
}

type stubPulseRepo struct {
	outcome repository.PulseSaveOutcome
}

func (r *stubPulseRepo) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error {
	_, err := r.SavePulseWithResult(ctx, pulse)
	return err
}

func (r *stubPulseRepo) SavePulseWithResult(ctx context.Context, pulse models.Pulse) (repository.PulseSaveResult, error) {
	out := r.outcome
	if out == "" {
		out = repository.PulseInserted
	}
	return repository.PulseSaveResult{Outcome: out, IndicatorsProcessed: len(pulse.Indicators)}, nil
}

func TestRunTrackedCollection_RecordsSuccessAndFailure(t *testing.T) {
	cpRepo := &stubCheckpointRepo{}
	statusRepo := &stubStatusRepo{}

	okClient := &stubPulseClient{
		pages: map[string][]byte{
			"": []byte(`{"count":1,"next":null,"results":[{"id":"p1","name":"One","created":"2026-12-30T00:00:00Z","modified":"2026-12-31T00:00:00Z","indicators":[]}]}`),
		},
	}
	okSvc := NewPulseService(okClient, &stubPulseRepo{outcome: repository.PulseInserted})

	summary, err := RunTrackedCollection(context.Background(), okSvc, cpRepo, statusRepo, CheckpointCollectOptions{
		Source: repository.DefaultCheckpointSource,
	})
	if err != nil {
		t.Fatalf("expected nil error on success, got %v", err)
	}
	if summary.PulsesInserted != 1 || statusRepo.markCalls != 1 || len(statusRepo.resultCalls) != 1 {
		t.Fatalf("unexpected success tracking: summary=%+v mark=%d results=%d", summary, statusRepo.markCalls, len(statusRepo.resultCalls))
	}
	firstSuccess := statusRepo.resultCalls[0].LastSuccessAt
	if firstSuccess == nil || statusRepo.resultCalls[0].LastStatus != repository.CollectionStatusOK {
		t.Fatalf("expected LastSuccessAt and status=ok, got %+v", statusRepo.resultCalls[0])
	}

	failSvc := NewPulseService(&stubPulseClient{err: errors.New("OTX 429 rate limit")}, &stubPulseRepo{})
	if _, err := RunTrackedCollection(context.Background(), failSvc, cpRepo, statusRepo, CheckpointCollectOptions{
		Source: repository.DefaultCheckpointSource,
	}); err == nil {
		t.Fatal("expected error on failed collection")
	}
	if len(statusRepo.resultCalls) != 2 || statusRepo.resultCalls[1].LastStatus != repository.CollectionStatusError {
		t.Fatalf("expected error status recorded, got %+v", statusRepo.resultCalls)
	}
	if statusRepo.rec.LastSuccessAt == nil || !statusRepo.rec.LastSuccessAt.Equal(*firstSuccess) {
		t.Fatalf("expected previous LastSuccessAt preserved after error, got %v vs %v", statusRepo.rec.LastSuccessAt, firstSuccess)
	}
}

func TestCollectionStatusService_MergesLiveAndPersistedStatus(t *testing.T) {
	lastOK := time.Now().UTC().Add(-15 * time.Minute)
	cpTime := time.Now().UTC().Add(-20 * time.Minute)
	statusRepo := &stubStatusRepo{
		rec: &repository.CollectionStatusRecord{
			Source:            repository.DefaultCheckpointSource,
			LastRunStartedAt:  &lastOK,
			LastRunFinishedAt: &lastOK,
			LastSuccessAt:     &lastOK,
			LastStatus:        repository.CollectionStatusOK,
			PulsesFetched:     12,
			PulsesInserted:    3,
			PulsesUpdated:     2,
			PulsesUnchanged:   7,
		},
	}
	cpRepo := &stubCheckpointRepo{
		cp: &repository.Checkpoint{
			Source:            repository.DefaultCheckpointSource,
			LastModifiedSince: cpTime,
		},
	}
	sched, err := scheduler.New(30*time.Minute, time.Minute, func(ctx context.Context) error { return nil })
	if err != nil {
		t.Fatalf("scheduler.New failed: %v", err)
	}

	svc := NewCollectionStatusService(repository.DefaultCheckpointSource, true, 30*time.Minute, time.Second, statusRepo, cpRepo, sched)
	resp, err := svc.GetCollectionStatus(context.Background())
	if err != nil {
		t.Fatalf("GetCollectionStatus failed: %v", err)
	}
	if !resp.Enabled || resp.Status != "ok" || resp.IntervalSeconds != 1800 {
		t.Fatalf("unexpected status response: %+v", resp)
	}
	if resp.LastSuccessfulSyncAt == nil || !resp.LastSuccessfulSyncAt.Equal(lastOK) {
		t.Fatalf("expected LastSuccessfulSyncAt=%s, got %v", lastOK, resp.LastSuccessfulSyncAt)
	}
	if resp.LastModifiedSince == nil || !resp.LastModifiedSince.Equal(cpTime) {
		t.Fatalf("expected LastModifiedSince=%s, got %v", cpTime, resp.LastModifiedSince)
	}
	if resp.NextRunAt == nil || !resp.NextRunAt.Equal(lastOK.Add(30*time.Minute)) {
		t.Fatalf("expected NextRunAt=%s, got %v", lastOK.Add(30*time.Minute), resp.NextRunAt)
	}
}
