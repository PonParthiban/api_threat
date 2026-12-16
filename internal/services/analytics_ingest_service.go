package services

import (
	"context"
	"errors"
	"log"
	"time"

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/kafka"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

const (
	defaultAnalyticsBatchSize    = 50
	defaultAnalyticsWriteTimeout = 15 * time.Second
	defaultAnalyticsRetryBackoff = 5 * time.Second
)

// AnalyticsIngestOptions controls batching, timeouts, and retry cadence for AnalyticsIngestService.
type AnalyticsIngestOptions struct {
	BatchSize    int
	WriteTimeout time.Duration
	RetryBackoff time.Duration
}

// BackfillSummary reports progress and outcome of RunBackfill.
type BackfillSummary struct {
	BatchesProcessed        int
	PulsesSynced            int
	LastPulseID             string
	Completed               bool
	SkippedBecauseCompleted bool
}

// AnalyticsIngestService loads current pulse + indicator snapshots from PostgreSQL,
// writes both ClickHouse tables in batches, and commits Kafka offsets only after both succeed.
type AnalyticsIngestService struct {
	pgRepo repository.AnalyticsSourceRepository
	ch     clickhouse.AnalyticsWriter
	opts   AnalyticsIngestOptions
}

// NewAnalyticsIngestService constructs an AnalyticsIngestService with validated defaults.
func NewAnalyticsIngestService(
	pgRepo repository.AnalyticsSourceRepository,
	chWriter clickhouse.AnalyticsWriter,
	opts AnalyticsIngestOptions,
) *AnalyticsIngestService {
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultAnalyticsBatchSize
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = defaultAnalyticsWriteTimeout
	}
	if opts.RetryBackoff <= 0 {
		opts.RetryBackoff = defaultAnalyticsRetryBackoff
	}

	return &AnalyticsIngestService{
		pgRepo: pgRepo,
		ch:     chWriter,
		opts:   opts,
	}
}

// IngestPulseIDs loads pulse + indicator snapshots in consistent PostgreSQL transactions
// and writes both analytics_pulses and pulse_indicators batches to ClickHouse.
func (s *AnalyticsIngestService) IngestPulseIDs(ctx context.Context, pulseIDs []string) (int, int, error) {
	if s == nil || s.pgRepo == nil || s.ch == nil {
		return 0, 0, errors.New("analytics ingest dependencies are nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(pulseIDs) == 0 {
		return 0, 0, nil
	}

	batch, err := s.pgRepo.LoadPulseBatchForAnalytics(ctx, pulseIDs)
	if err != nil {
		return 0, 0, err
	}

	writeCtx, cancelWrite := context.WithTimeout(ctx, s.opts.WriteTimeout)
	defer cancelWrite()

	if err := s.ch.InsertPulsesBatch(writeCtx, batch.Pulses); err != nil {
		return 0, 0, err
	}
	if err := s.ch.InsertIndicatorsBatch(writeCtx, batch.Indicators); err != nil {
		return 0, 0, err
	}

	return len(batch.Pulses), len(batch.Indicators), nil
}

// ProcessConsumerBatch ingests all pulses referenced by batch and commits Kafka offsets
// ONLY after BOTH ClickHouse inserts succeed.
func (s *AnalyticsIngestService) ProcessConsumerBatch(
	ctx context.Context,
	consumer kafka.BatchConsumer,
	batch kafka.ConsumerBatch,
) (int, int, error) {
	if consumer == nil {
		return 0, 0, errors.New("Kafka batch consumer is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	pulses, indicators, err := s.IngestPulseIDs(ctx, batch.PulseIDs)
	if err != nil {
		return 0, 0, err
	}

	if err := consumer.CommitBatch(ctx, batch.Records); err != nil {
		return pulses, indicators, err
	}
	return pulses, indicators, nil
}

// RunBackfill performs a one-time resumable keyset backfill from PostgreSQL into ClickHouse.
func (s *AnalyticsIngestService) RunBackfill(ctx context.Context) (BackfillSummary, error) {
	var summary BackfillSummary
	if s == nil || s.pgRepo == nil || s.ch == nil {
		return summary, errors.New("analytics backfill dependencies are nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	state, err := s.ch.GetBackfillState(ctx, clickhouse.BackfillJobPulses)
	if err != nil {
		return summary, err
	}
	summary.LastPulseID = state.LastPulseID
	summary.Completed = state.Completed
	if state.Completed {
		summary.SkippedBecauseCompleted = true
		return summary, nil
	}

	lastID := state.LastPulseID
	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}

		ids, err := s.pgRepo.ListPulseIDsAfter(ctx, lastID, s.opts.BatchSize)
		if err != nil {
			return summary, err
		}
		if len(ids) == 0 {
			if err := s.ch.SaveBackfillState(ctx, models.AnalyticsBackfillState{
				JobName:     clickhouse.BackfillJobPulses,
				LastPulseID: lastID,
				Completed:   true,
			}); err != nil {
				return summary, err
			}
			summary.Completed = true
			return summary, nil
		}

		pulsesSynced, _, err := s.IngestPulseIDs(ctx, ids)
		if err != nil {
			return summary, err
		}

		lastID = ids[len(ids)-1]
		if err := s.ch.SaveBackfillState(ctx, models.AnalyticsBackfillState{
			JobName:     clickhouse.BackfillJobPulses,
			LastPulseID: lastID,
			Completed:   false,
		}); err != nil {
			return summary, err
		}

		summary.BatchesProcessed++
		summary.PulsesSynced += pulsesSynced
		summary.LastPulseID = lastID
	}
}

// ConsumeLoop runs a single sequential analytics consumer loop until ctx is canceled.
// If ClickHouse fails for a batch, that batch is retried with backoff before any offset is committed.
func (s *AnalyticsIngestService) ConsumeLoop(ctx context.Context, consumer kafka.BatchConsumer) error {
	if s == nil || s.pgRepo == nil || s.ch == nil {
		return errors.New("analytics ingest dependencies are nil")
	}
	if consumer == nil {
		return errors.New("Kafka batch consumer is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		if ctx.Err() != nil {
			return nil
		}

		batch, err := consumer.PollBatch(ctx, s.opts.BatchSize)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return nil
			}
			log.Printf("Kafka poll error (retrying in %s): %v", s.opts.RetryBackoff, err)
			if !waitRetryOrCancel(ctx, s.opts.RetryBackoff) {
				return nil
			}
			continue
		}

		if len(batch.Records) == 0 {
			continue
		}

		for {
			pulses, indicators, procErr := s.ProcessConsumerBatch(ctx, consumer, batch)
			if procErr == nil {
				if pulses > 0 || len(batch.Records) > 0 {
					log.Printf(
						"Synced %d pulse(s) / %d indicator row(s) from %d Kafka record(s)",
						pulses,
						indicators,
						len(batch.Records),
					)
				}
				break
			}

			if ctx.Err() != nil || errors.Is(procErr, context.Canceled) {
				return nil
			}
			log.Printf(
				"Analytics batch ingest failed without committing offsets (%d records, retrying in %s): %v",
				len(batch.Records),
				s.opts.RetryBackoff,
				procErr,
			)
			if !waitRetryOrCancel(ctx, s.opts.RetryBackoff) {
				return nil
			}
		}
	}
}

func waitRetryOrCancel(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
