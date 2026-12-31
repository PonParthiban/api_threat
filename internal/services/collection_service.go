package services

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/scheduler"
)

const statusPersistTimeout = 5 * time.Second

// CollectionStatusProvider exposes current and last-completed pulse collection metadata.
type CollectionStatusProvider interface {
	GetCollectionStatus(ctx context.Context) (models.CollectionStatusResponse, error)
}

// CollectionStatusService merges persisted PostgreSQL collection status with optional
// live in-process scheduler state (when the collector runs inside cmd/server).
type CollectionStatusService struct {
	source       string
	enabled      bool
	interval     time.Duration
	queryTimeout time.Duration
	statusRepo   repository.CollectionStatusRepository
	cpRepo       repository.CheckpointRepository
	sched        *scheduler.Scheduler
}

var _ CollectionStatusProvider = (*CollectionStatusService)(nil)

// NewCollectionStatusService constructs a CollectionStatusService.
func NewCollectionStatusService(
	source string,
	enabled bool,
	interval time.Duration,
	queryTimeout time.Duration,
	statusRepo repository.CollectionStatusRepository,
	cpRepo repository.CheckpointRepository,
	sched *scheduler.Scheduler,
) *CollectionStatusService {
	if strings.TrimSpace(source) == "" {
		source = repository.DefaultCheckpointSource
	}
	if queryTimeout <= 0 {
		queryTimeout = defaultAPIQueryTimeout
	}
	return &CollectionStatusService{
		source:       source,
		enabled:      enabled,
		interval:     interval,
		queryTimeout: queryTimeout,
		statusRepo:   statusRepo,
		cpRepo:       cpRepo,
		sched:        sched,
	}
}

// GetCollectionStatus returns the combined live + persisted collection status.
func (s *CollectionStatusService) GetCollectionStatus(ctx context.Context) (models.CollectionStatusResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	qCtx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()

	resp := models.CollectionStatusResponse{
		Source:          s.source,
		Enabled:         s.enabled,
		Status:          repository.CollectionStatusIdle,
		IntervalSeconds: int(s.interval.Seconds()),
	}
	if !s.enabled {
		resp.Status = "disabled"
	}

	if s.statusRepo != nil {
		rec, err := s.statusRepo.GetCollectionStatus(qCtx, s.source)
		if err != nil {
			return models.CollectionStatusResponse{}, err
		}
		if rec != nil {
			resp.Status = rec.LastStatus
			resp.LastRunStartedAt = utcTimePtr(rec.LastRunStartedAt)
			resp.LastRunFinishedAt = utcTimePtr(rec.LastRunFinishedAt)
			resp.LastSuccessfulSyncAt = utcTimePtr(rec.LastSuccessAt)
			resp.LastError = rec.LastError
			resp.PulsesFetched = rec.PulsesFetched
			resp.PulsesInserted = rec.PulsesInserted
			resp.PulsesUpdated = rec.PulsesUpdated
			resp.PulsesUnchanged = rec.PulsesUnchanged
			resp.PulsesFailed = rec.PulsesFailed
			if rec.LastStatus == repository.CollectionStatusRunning {
				resp.Running = true
			}
		}
	}

	if s.cpRepo != nil {
		cp, err := s.cpRepo.GetCheckpoint(qCtx, s.source)
		if err != nil {
			return models.CollectionStatusResponse{}, err
		}
		if cp != nil {
			t := cp.LastModifiedSince.UTC()
			resp.LastModifiedSince = &t
		}
	}

	if s.sched != nil {
		live := s.sched.Status()
		resp.RunCount = live.RunCount
		resp.LastDurationMs = live.LastDuration.Milliseconds()
		if !live.LastStartedAt.IsZero() {
			t := live.LastStartedAt.UTC()
			resp.LastRunStartedAt = &t
		}
		if !live.LastFinishedAt.IsZero() {
			t := live.LastFinishedAt.UTC()
			resp.LastRunFinishedAt = &t
		}
		if live.Running {
			resp.Running = true
			resp.Status = repository.CollectionStatusRunning
		} else if live.RunCount > 0 {
			resp.Running = false
			if live.LastError != "" {
				resp.Status = repository.CollectionStatusError
				resp.LastError = live.LastError
			} else {
				resp.Status = repository.CollectionStatusOK
				resp.LastError = ""
				if resp.LastSuccessfulSyncAt == nil && resp.LastRunFinishedAt != nil {
					t := resp.LastRunFinishedAt.UTC()
					resp.LastSuccessfulSyncAt = &t
				}
			}
		}
	}

	if s.enabled && s.interval > 0 && !resp.Running {
		if resp.LastRunFinishedAt != nil {
			next := resp.LastRunFinishedAt.Add(s.interval).UTC()
			resp.NextRunAt = &next
		} else if resp.LastRunStartedAt != nil {
			next := resp.LastRunStartedAt.Add(s.interval).UTC()
			resp.NextRunAt = &next
		}
	}

	return resp, nil
}

// CollectionResultError converts a collection summary and error into a single run error.
func CollectionResultError(summary CollectSummary, collectErr error) error {
	if collectErr != nil {
		return fmt.Errorf("collection error: %w", collectErr)
	}
	if summary.PulsesFailed > 0 {
		return fmt.Errorf("%d pulse(s) failed to save", summary.PulsesFailed)
	}
	return nil
}

// RunTrackedCollection runs CollectWithCheckpoint while persisting start/finish/error/counts
// into statusRepo (when non-nil). It uses context.WithoutCancel for final status persistence
// so graceful shutdown still records the final outcome accurately.
func RunTrackedCollection(
	ctx context.Context,
	pulseService *PulseService,
	cpRepo repository.CheckpointRepository,
	statusRepo repository.CollectionStatusRepository,
	opts CheckpointCollectOptions,
) (CollectSummary, error) {
	source := strings.TrimSpace(opts.Source)
	if source == "" {
		source = repository.DefaultCheckpointSource
	}
	opts.Source = source

	startedAt := time.Now().UTC()
	if statusRepo != nil {
		markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
		if err := statusRepo.MarkCollectionRunning(markCtx, source, startedAt); err != nil {
			log.Printf("Warning: failed to persist collection running status: %v", err)
		}
		cancel()
	}

	summary, collectErr := pulseService.CollectWithCheckpoint(ctx, cpRepo, opts)
	finishedAt := time.Now().UTC()

	runErr := CollectionResultError(summary, collectErr)

	if statusRepo != nil {
		status := repository.CollectionStatusOK
		lastErr := ""
		var successAt *time.Time
		if runErr != nil {
			status = repository.CollectionStatusError
			lastErr = runErr.Error()
		} else {
			t := finishedAt
			successAt = &t
		}
		rec := repository.CollectionStatusRecord{
			Source:            source,
			LastRunStartedAt:  &startedAt,
			LastRunFinishedAt: &finishedAt,
			LastSuccessAt:     successAt,
			LastStatus:        status,
			LastError:         lastErr,
			PulsesFetched:     summary.PulsesFetched,
			PulsesInserted:    summary.PulsesInserted,
			PulsesUpdated:     summary.PulsesUpdated,
			PulsesUnchanged:   summary.PulsesUnchanged,
			PulsesFailed:      summary.PulsesFailed,
		}
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
		if err := statusRepo.RecordCollectionResult(saveCtx, rec); err != nil {
			log.Printf("Warning: failed to persist collection result status: %v", err)
		}
		cancel()
	}

	return summary, runErr
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}
