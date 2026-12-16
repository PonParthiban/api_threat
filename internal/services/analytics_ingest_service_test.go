package services

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/kafka"
	"alienvault-collector/internal/models"

	"github.com/twmb/franz-go/pkg/kgo"
)

type fakeAnalyticsSourceRepo struct {
	pulses map[string]models.PulseAnalyticsRow
	inds   map[string][]models.IndicatorAnalyticsRow
}

func (f *fakeAnalyticsSourceRepo) ListPulseIDsAfter(ctx context.Context, afterPulseID string, limit int) ([]string, error) {
	ids := make([]string, 0, len(f.pulses))
	for id := range f.pulses {
		if id > afterPulseID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	return ids, nil
}

func (f *fakeAnalyticsSourceRepo) LoadPulseBatchForAnalytics(ctx context.Context, pulseIDs []string) (models.AnalyticsBatch, error) {
	var batch models.AnalyticsBatch
	for _, id := range pulseIDs {
		p, ok := f.pulses[id]
		if !ok {
			continue
		}
		batch.Pulses = append(batch.Pulses, p)
		batch.Indicators = append(batch.Indicators, f.inds[id]...)
	}
	return batch, nil
}

type fakeClickHouseWriter struct {
	insertPulsesFn     func(ctx context.Context, rows []models.PulseAnalyticsRow) error
	insertIndicatorsFn func(ctx context.Context, rows []models.IndicatorAnalyticsRow) error

	pulsesBatches     [][]models.PulseAnalyticsRow
	indicatorsBatches [][]models.IndicatorAnalyticsRow
	state             models.AnalyticsBackfillState
}

func (f *fakeClickHouseWriter) EnsureSchema(ctx context.Context) error { return nil }

func (f *fakeClickHouseWriter) InsertPulsesBatch(ctx context.Context, rows []models.PulseAnalyticsRow) error {
	if f.insertPulsesFn != nil {
		if err := f.insertPulsesFn(ctx, rows); err != nil {
			return err
		}
	}
	cp := make([]models.PulseAnalyticsRow, len(rows))
	copy(cp, rows)
	f.pulsesBatches = append(f.pulsesBatches, cp)
	return nil
}

func (f *fakeClickHouseWriter) InsertIndicatorsBatch(ctx context.Context, rows []models.IndicatorAnalyticsRow) error {
	if f.insertIndicatorsFn != nil {
		if err := f.insertIndicatorsFn(ctx, rows); err != nil {
			return err
		}
	}
	cp := make([]models.IndicatorAnalyticsRow, len(rows))
	copy(cp, rows)
	f.indicatorsBatches = append(f.indicatorsBatches, cp)
	return nil
}

func (f *fakeClickHouseWriter) GetBackfillState(ctx context.Context, jobName string) (models.AnalyticsBackfillState, error) {
	st := f.state
	st.JobName = jobName
	return st, nil
}

func (f *fakeClickHouseWriter) SaveBackfillState(ctx context.Context, state models.AnalyticsBackfillState) error {
	f.state = state
	return nil
}

type fakeBatchConsumer struct {
	commits int
	lastRec []*kgo.Record
}

func (f *fakeBatchConsumer) PollBatch(ctx context.Context, maxRecords int) (kafka.ConsumerBatch, error) {
	return kafka.ConsumerBatch{}, nil
}

func (f *fakeBatchConsumer) CommitBatch(ctx context.Context, records []*kgo.Record) error {
	f.commits++
	f.lastRec = records
	return nil
}

func (f *fakeBatchConsumer) Close() {}

func TestAnalyticsIngest_CommitsOffsetsOnlyAfterBothInsertsSucceed(t *testing.T) {
	src := &fakeAnalyticsSourceRepo{
		pulses: map[string]models.PulseAnalyticsRow{
			"p1": {PulseID: "p1", Version: 100},
		},
		inds: map[string][]models.IndicatorAnalyticsRow{
			"p1": {{PulseID: "p1", IndicatorID: 1, Indicator: "192.0.2.1", Type: "IPv4", Version: 100}},
		},
	}

	failPulses := true
	failIndicators := true
	writer := &fakeClickHouseWriter{
		insertPulsesFn: func(ctx context.Context, rows []models.PulseAnalyticsRow) error {
			if failPulses {
				return errors.New("clickhouse pulses insert failed")
			}
			return nil
		},
		insertIndicatorsFn: func(ctx context.Context, rows []models.IndicatorAnalyticsRow) error {
			if failIndicators {
				return errors.New("clickhouse indicators insert failed")
			}
			return nil
		},
	}

	consumer := &fakeBatchConsumer{}
	svc := NewAnalyticsIngestService(src, writer, AnalyticsIngestOptions{BatchSize: 10, WriteTimeout: 2 * time.Second})
	batch := kafka.ConsumerBatch{
		Records:  []*kgo.Record{{Key: []byte("p1")}},
		PulseIDs: []string{"p1"},
	}

	// 1. Pulses insert fails -> indicators skipped, offset NOT committed.
	if _, _, err := svc.ProcessConsumerBatch(context.Background(), consumer, batch); err == nil {
		t.Fatal("expected error when pulses insert fails")
	}
	if consumer.commits != 0 || len(writer.indicatorsBatches) != 0 {
		t.Fatalf("expected 0 commits and 0 indicator batches, got commits=%d indBatches=%d", consumer.commits, len(writer.indicatorsBatches))
	}

	// 2. Pulses insert succeeds, indicators insert STILL fails -> offset NOT committed!
	failPulses = false
	if _, _, err := svc.ProcessConsumerBatch(context.Background(), consumer, batch); err == nil {
		t.Fatal("expected error when indicators insert fails")
	}
	if consumer.commits != 0 {
		t.Fatalf("expected 0 commits when second ClickHouse insert failed, got %d", consumer.commits)
	}

	// 3. Both inserts succeed on retry -> offset IS committed once.
	failIndicators = false
	pulses, inds, err := svc.ProcessConsumerBatch(context.Background(), consumer, batch)
	if err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if pulses != 1 || inds != 1 || consumer.commits != 1 {
		t.Fatalf("unexpected success outcome: pulses=%d inds=%d commits=%d", pulses, inds, consumer.commits)
	}
}

func TestAnalyticsIngest_ResumableOneTimeBackfill(t *testing.T) {
	src := &fakeAnalyticsSourceRepo{
		pulses: map[string]models.PulseAnalyticsRow{
			"p1": {PulseID: "p1", Version: 1},
			"p2": {PulseID: "p2", Version: 2},
			"p3": {PulseID: "p3", Version: 3},
			"p4": {PulseID: "p4", Version: 4},
			"p5": {PulseID: "p5", Version: 5},
		},
		inds: map[string][]models.IndicatorAnalyticsRow{},
	}

	failBatch2 := true
	writer := &fakeClickHouseWriter{
		insertPulsesFn: func(ctx context.Context, rows []models.PulseAnalyticsRow) error {
			if failBatch2 && len(rows) > 0 && rows[0].PulseID == "p3" {
				return errors.New("transient clickhouse outage on batch 2")
			}
			return nil
		},
	}

	svc := NewAnalyticsIngestService(src, writer, AnalyticsIngestOptions{BatchSize: 2, WriteTimeout: 2 * time.Second})

	// Run 1: batch [p1, p2] succeeds and checkpoints p2; batch [p3, p4] fails!
	sum1, err1 := svc.RunBackfill(context.Background())
	if err1 == nil {
		t.Fatal("expected run 1 to fail on batch 2")
	}
	if sum1.LastPulseID != "p2" || sum1.Completed {
		t.Fatalf("unexpected run 1 summary: %+v", sum1)
	}
	if writer.state.JobName != clickhouse.BackfillJobPulses || writer.state.LastPulseID != "p2" || writer.state.Completed {
		t.Fatalf("unexpected persisted backfill state after partial failure: %+v", writer.state)
	}

	// Run 2: recovers and resumes cleanly from p3 without re-inserting p1/p2.
	failBatch2 = false
	sum2, err2 := svc.RunBackfill(context.Background())
	if err2 != nil {
		t.Fatalf("expected resumed backfill to succeed, got %v", err2)
	}
	if !sum2.Completed || sum2.PulsesSynced != 3 || sum2.LastPulseID != "p5" {
		t.Fatalf("unexpected run 2 summary: %+v", sum2)
	}
	if !writer.state.Completed || writer.state.LastPulseID != "p5" {
		t.Fatalf("expected completed checkpoint at p5, got %+v", writer.state)
	}

	// Run 3: one-time backfill already completed -> immediate no-op skip!
	batchesBefore := len(writer.pulsesBatches)
	sum3, err3 := svc.RunBackfill(context.Background())
	if err3 != nil || !sum3.SkippedBecauseCompleted || len(writer.pulsesBatches) != batchesBefore {
		t.Fatalf("expected one-time skip on run 3, sum=%+v err=%v", sum3, err3)
	}
}
