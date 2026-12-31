package repository

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type queryCall struct {
	sql  string
	args []any
}

type fakeRow struct {
	inserted bool
	err      error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) > 0 {
		if b, ok := dest[0].(*bool); ok {
			*b = r.inserted
		}
	}
	return nil
}

type fakeTx struct {
	pgx.Tx
	queryRowFn     func(ctx context.Context, sql string, args ...any) pgx.Row
	execFn         func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	commitErr      error
	rollbackErr    error
	queryRowCalls  []queryCall
	execCalls      []queryCall
	commitCalls    int
	rollbackCalls  int
	rollbackCtxErr error
	closed         bool
}

func (f *fakeTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	f.queryRowCalls = append(f.queryRowCalls, queryCall{sql: sql, args: args})
	if f.queryRowFn != nil {
		return f.queryRowFn(ctx, sql, args...)
	}
	return fakeRow{inserted: true}
}

func (f *fakeTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	f.execCalls = append(f.execCalls, queryCall{sql: sql, args: arguments})
	if f.execFn != nil {
		return f.execFn(ctx, sql, arguments...)
	}
	return pgconn.CommandTag{}, nil
}

func (f *fakeTx) Commit(ctx context.Context) error {
	f.commitCalls++
	if f.commitErr != nil {
		return f.commitErr
	}
	f.closed = true
	return nil
}

func (f *fakeTx) Rollback(ctx context.Context) error {
	f.rollbackCalls++
	f.rollbackCtxErr = ctx.Err()
	if f.closed {
		return pgx.ErrTxClosed
	}
	f.closed = true
	return f.rollbackErr
}

type fakeTxBeginner struct {
	tx         *fakeTx
	beginErr   error
	beginCalls int
}

func (f *fakeTxBeginner) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return fakeRow{err: errors.New("unexpected non-transactional QueryRow call")}
}

func (f *fakeTxBeginner) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected non-transactional Exec call")
}

func (f *fakeTxBeginner) Begin(ctx context.Context) (pgx.Tx, error) {
	f.beginCalls++
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	return f.tx, nil
}

func samplePulse() models.Pulse {
	return models.Pulse{
		ID:          "pulse-123",
		Name:        "Sample Threat Pulse",
		Description: "Test description",
		AuthorName:  "analyst",
		TLP:         "white",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-02T00:00:00Z",
		Indicators: []models.Indicator{
			{
				ID:        101,
				Indicator: "192.0.2.1",
				Type:      "IPv4",
				IsActive:  1,
				Created:   "2026-01-01T00:00:00Z",
			},
			{
				ID:        102,
				Indicator: "example.invalid",
				Type:      "domain",
				IsActive:  0,
				Created:   "2026-01-01T01:00:00Z",
			},
		},
	}
}

func TestSavePulseWithIndicators_Success(t *testing.T) {
	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	pulse := samplePulse()
	res, err := repo.SavePulseWithResult(context.Background(), pulse)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res.Outcome != PulseInserted || res.IndicatorsProcessed != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}

	if pool.beginCalls != 1 {
		t.Fatalf("expected 1 Begin call, got %d", pool.beginCalls)
	}
	if tx.commitCalls != 1 {
		t.Fatalf("expected 1 Commit call, got %d", tx.commitCalls)
	}
	if tx.rollbackCalls != 1 {
		t.Fatalf("expected deferred Rollback call, got %d", tx.rollbackCalls)
	}
	if len(tx.queryRowCalls) != 1 || !strings.Contains(tx.queryRowCalls[0].sql, "INSERT INTO pulses") {
		t.Fatalf("expected 1 pulse upsert QueryRow call, got %+v", tx.queryRowCalls)
	}
	if len(tx.execCalls) != 3 {
		t.Fatalf("expected 2 indicator Exec calls + 1 outbox Exec call, got %d", len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "INSERT INTO indicators") {
		t.Fatalf("expected indicator upsert SQL, got %s", tx.execCalls[0].sql)
	}
	if !strings.Contains(tx.execCalls[2].sql, "INSERT INTO public.outbox_events") {
		t.Fatalf("expected outbox insert SQL, got %s", tx.execCalls[2].sql)
	}
	if tx.execCalls[2].args[2] != models.PulseEventCreated {
		t.Fatalf("expected event type %s, got %v", models.PulseEventCreated, tx.execCalls[2].args[2])
	}
	if isActive, ok := tx.execCalls[0].args[4].(bool); !ok || !isActive {
		t.Fatalf("expected first indicator is_active=true, got %v", tx.execCalls[0].args[4])
	}
	if isActive, ok := tx.execCalls[1].args[4].(bool); !ok || isActive {
		t.Fatalf("expected second indicator is_active=false, got %v", tx.execCalls[1].args[4])
	}
}

func TestSavePulseWithIndicators_NoIndicators(t *testing.T) {
	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	pulse := samplePulse()
	pulse.Indicators = nil

	if err := repo.SavePulseWithIndicators(context.Background(), pulse); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if len(tx.queryRowCalls) != 1 {
		t.Fatalf("expected 1 pulse QueryRow call, got %d", len(tx.queryRowCalls))
	}
	if len(tx.execCalls) != 1 || !strings.Contains(tx.execCalls[0].sql, "INSERT INTO public.outbox_events") {
		t.Fatalf("expected 1 outbox Exec call without indicators, got %+v", tx.execCalls)
	}
	if tx.commitCalls != 1 {
		t.Fatalf("expected 1 Commit call, got %d", tx.commitCalls)
	}
}

func TestSavePulseWithResult_UnchangedSkipsIndicators(t *testing.T) {
	tx := &fakeTx{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return fakeRow{err: pgx.ErrNoRows}
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	res, err := repo.SavePulseWithResult(context.Background(), samplePulse())
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res.Outcome != PulseUnchanged {
		t.Fatalf("expected PulseUnchanged, got %q", res.Outcome)
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected 0 indicator Exec calls for unchanged pulse, got %d", len(tx.execCalls))
	}
	if tx.commitCalls != 1 {
		t.Fatalf("expected Commit to still succeed cleanly, got %d", tx.commitCalls)
	}
}

func TestSavePulseWithResult_UpdatedSoftDeleteOptIn(t *testing.T) {
	tx := &fakeTx{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return fakeRow{inserted: false}
		},
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			if strings.Contains(sql, "SET removed_at = NOW()") {
				return pgconn.NewCommandTag("UPDATE 3"), nil
			}
			return pgconn.CommandTag{}, nil
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	// Default (SoftDeleteRemovedIndicators=false) leaves missing indicators untouched.
	resDefault, err := repo.SavePulseWithResult(context.Background(), samplePulse())
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if resDefault.Outcome != PulseUpdated || resDefault.IndicatorsProcessed != 2 || resDefault.IndicatorsPruned != 0 {
		t.Fatalf("unexpected default result: %+v", resDefault)
	}
	if len(tx.execCalls) != 3 {
		t.Fatalf("expected 2 indicator upserts + 1 outbox insert when soft delete is disabled, got %d", len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[2].sql, "INSERT INTO public.outbox_events") || tx.execCalls[2].args[2] != models.PulseEventUpdated {
		t.Fatalf("expected pulse.updated outbox insert, got %+v", tx.execCalls[2])
	}

	// Enabling SoftDeleteRemovedIndicators soft-deletes missing indicators instead of hard-deleting.
	tx.execCalls = nil
	repo.SoftDeleteRemovedIndicators = true
	res, err := repo.SavePulseWithResult(context.Background(), samplePulse())
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res.Outcome != PulseUpdated || res.IndicatorsProcessed != 2 || res.IndicatorsPruned != 3 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(tx.execCalls) != 4 {
		t.Fatalf("expected 2 indicator upserts + 1 soft-delete update + 1 outbox insert, got %d", len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[2].sql, "UPDATE indicators SET removed_at = NOW()") {
		t.Fatalf("expected 3rd Exec to soft-delete removed indicators, got %s", tx.execCalls[2].sql)
	}
	if !strings.Contains(tx.execCalls[3].sql, "INSERT INTO public.outbox_events") {
		t.Fatalf("expected final Exec to insert outbox event, got %s", tx.execCalls[3].sql)
	}
	if strings.Contains(tx.execCalls[2].sql, "DELETE") {
		t.Fatalf("must not hard-delete indicators, got %s", tx.execCalls[2].sql)
	}

	// Updating to zero indicators soft-deletes all active indicators for the pulse and emits one outbox event.
	tx.execCalls = nil
	emptyPulse := samplePulse()
	emptyPulse.Indicators = nil
	if _, err := repo.SavePulseWithResult(context.Background(), emptyPulse); err != nil {
		t.Fatalf("expected nil error on empty updated indicators, got %v", err)
	}
	if len(tx.execCalls) != 2 ||
		!strings.Contains(tx.execCalls[0].sql, "UPDATE indicators SET removed_at = NOW(), is_active = false WHERE pulse_id = $1 AND removed_at IS NULL") ||
		!strings.Contains(tx.execCalls[1].sql, "INSERT INTO public.outbox_events") {
		t.Fatalf("expected soft-delete update + outbox insert for empty updated indicators, got %+v", tx.execCalls)
	}
}

func TestComputeIndicatorsHash_ModeAndOrder(t *testing.T) {
	inds := samplePulse().Indicators
	hFalse := computeIndicatorsHash(inds, false)
	hTrue := computeIndicatorsHash(inds, true)
	if hFalse == hTrue {
		t.Fatal("expected different indicators hash when SoftDeleteRemovedIndicators flips")
	}

	reordered := []models.Indicator{inds[1], inds[0]}
	if got := computeIndicatorsHash(reordered, false); got != hFalse {
		t.Fatal("expected order-independent hash for identical deduplicated indicators")
	}
}

func TestDeduplicateIndicators(t *testing.T) {
	pulse := samplePulse()
	pulse.Indicators = append(pulse.Indicators, models.Indicator{
		ID:        101,
		Indicator: "192.0.2.99",
		Type:      "IPv4",
		IsActive:  0,
		Created:   "2026-01-02T00:00:00Z",
	})

	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	res, err := repo.SavePulseWithResult(context.Background(), pulse)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res.IndicatorsProcessed != 2 {
		t.Fatalf("expected 2 deduplicated indicators, got %d", res.IndicatorsProcessed)
	}
	if len(tx.execCalls) != 3 {
		t.Fatalf("expected 2 indicator Exec calls + 1 outbox Exec call after deduplication, got %d", len(tx.execCalls))
	}
	if got := tx.execCalls[0].args[2]; got != "192.0.2.99" {
		t.Fatalf("expected latest duplicate entry to win, got %v", got)
	}
}

func TestSavePulseWithIndicators_BeginError(t *testing.T) {
	beginErr := errors.New("connection refused")
	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx, beginErr: beginErr}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, beginErr) {
		t.Fatalf("expected error wrapping %v, got %v", beginErr, err)
	}
	if len(tx.queryRowCalls) != 0 || len(tx.execCalls) != 0 || tx.commitCalls != 0 || tx.rollbackCalls != 0 {
		t.Fatalf("expected no tx operations when Begin fails")
	}
}

func TestSavePulseWithIndicators_InsertPulseError_RollsBack(t *testing.T) {
	insertErr := errors.New("pulse constraint error")
	tx := &fakeTx{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return fakeRow{err: insertErr}
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, insertErr) {
		t.Fatalf("expected error wrapping %v, got %v", insertErr, err)
	}
	if len(tx.queryRowCalls) != 1 || len(tx.execCalls) != 0 {
		t.Fatalf("expected 1 QueryRow and 0 Exec calls before aborting, got %d QueryRow / %d Exec", len(tx.queryRowCalls), len(tx.execCalls))
	}
	if tx.commitCalls != 0 {
		t.Fatalf("expected 0 Commit calls on failure, got %d", tx.commitCalls)
	}
	if tx.rollbackCalls != 1 {
		t.Fatalf("expected 1 Rollback call on failure, got %d", tx.rollbackCalls)
	}
}

func TestSavePulseWithIndicators_InsertIndicatorError_RollsBack(t *testing.T) {
	indicatorErr := errors.New("indicator insert failed")
	callCount := 0
	tx := &fakeTx{
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			callCount++
			if callCount == 2 {
				return pgconn.CommandTag{}, indicatorErr
			}
			return pgconn.CommandTag{}, nil
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, indicatorErr) {
		t.Fatalf("expected error wrapping %v, got %v", indicatorErr, err)
	}
	if len(tx.execCalls) != 2 {
		t.Fatalf("expected failure on 2nd indicator Exec call, got %d calls", len(tx.execCalls))
	}
	if tx.commitCalls != 0 {
		t.Fatalf("expected 0 Commit calls on indicator failure, got %d", tx.commitCalls)
	}
	if tx.rollbackCalls != 1 {
		t.Fatalf("expected 1 Rollback call on indicator failure, got %d", tx.rollbackCalls)
	}
}

func TestSavePulseWithIndicators_CommitError(t *testing.T) {
	commitErr := errors.New("serialization failure")
	tx := &fakeTx{commitErr: commitErr}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, commitErr) {
		t.Fatalf("expected error wrapping %v, got %v", commitErr, err)
	}
	if tx.rollbackCalls != 1 {
		t.Fatalf("expected Rollback attempt after Commit failure, got %d", tx.rollbackCalls)
	}
}

func TestSavePulseWithIndicators_RollbackErrorJoined(t *testing.T) {
	insertErr := errors.New("insert failed")
	rbErr := errors.New("rollback connection dropped")
	tx := &fakeTx{
		rollbackErr: rbErr,
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return fakeRow{err: insertErr}
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, insertErr) {
		t.Fatalf("expected error to wrap insert error %v, got %v", insertErr, err)
	}
	if !errors.Is(err, rbErr) {
		t.Fatalf("expected error to wrap rollback error %v, got %v", rbErr, err)
	}
}

func TestSavePulseWithIndicators_CanceledMidTransactionStillRollsBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tx := &fakeTx{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			// Simulate context cancellation after pulse upsert succeeds.
			cancel()
			return fakeRow{inserted: true}
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(ctx, samplePulse())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if tx.commitCalls != 0 {
		t.Fatalf("expected 0 Commit calls, got %d", tx.commitCalls)
	}
	if tx.rollbackCalls != 1 {
		t.Fatalf("expected 1 Rollback call, got %d", tx.rollbackCalls)
	}
	if tx.rollbackCtxErr != nil {
		t.Fatalf("expected rollback context to remain active (nil Err), got %v", tx.rollbackCtxErr)
	}
}

func TestSavePulseWithIndicators_PreCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(ctx, samplePulse())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if pool.beginCalls != 0 {
		t.Fatalf("expected 0 Begin calls when context is already canceled, got %d", pool.beginCalls)
	}
}

func TestRepository_NilGuards(t *testing.T) {
	repo := NewPulseRepository(nil)
	if err := repo.SavePulseWithIndicators(context.Background(), samplePulse()); err == nil {
		t.Fatal("expected error for nil database pool")
	}
	if _, err := repo.SavePulseWithResult(context.Background(), samplePulse()); err == nil {
		t.Fatal("expected error for nil database pool")
	}
	if err := InsertPulse(context.Background(), nil, samplePulse()); err == nil {
		t.Fatal("expected error for nil DBTX in InsertPulse")
	}
	if err := InsertIndicators(context.Background(), nil, samplePulse()); err == nil {
		t.Fatal("expected error for nil DBTX in InsertIndicators")
	}
}

func TestNormalizeStringSlice(t *testing.T) {
	got := normalizeStringSlice([]string{" Finance ", "", "finance", "  Gov  ", "GOV"})
	if len(got) != 2 || got[0] != "Finance" || got[1] != "Gov" {
		t.Fatalf("unexpected normalized slice: %v", got)
	}
	empty := normalizeStringSlice(nil)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
}

func TestSavePulseWithResult_OutboxInsertError_RollsBack(t *testing.T) {
	outboxErr := errors.New("outbox table unavailable")
	tx := &fakeTx{
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			if strings.Contains(sql, "INSERT INTO public.outbox_events") {
				return pgconn.CommandTag{}, outboxErr
			}
			return pgconn.CommandTag{}, nil
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	if _, err := repo.SavePulseWithResult(context.Background(), samplePulse()); !errors.Is(err, outboxErr) {
		t.Fatalf("expected outbox error, got %v", err)
	}
	if tx.commitCalls != 0 || tx.rollbackCalls != 1 {
		t.Fatalf("expected rollback without commit on outbox error (commits=%d rollbacks=%d)", tx.commitCalls, tx.rollbackCalls)
	}
}

func TestParseOTXTimestamp(t *testing.T) {
	if got, err := ParseOTXTimestamp(""); err != nil || got != nil {
		t.Fatalf("expected nil, nil for empty timestamp, got %v, %v", got, err)
	}

	rfc, err := ParseOTXTimestamp("2026-12-31T14:30:45+05:30")
	if err != nil || rfc == nil {
		t.Fatalf("unexpected error parsing RFC3339 with offset: %v", err)
	}
	if rfc.Location() != time.UTC || rfc.Format(time.RFC3339) != "2026-12-31T09:00:45Z" {
		t.Fatalf("expected UTC 2026-12-31T09:00:45Z, got %s", rfc.Format(time.RFC3339))
	}

	naive, err := ParseOTXTimestamp("2026-12-31T12:05:10.123456")
	if err != nil || naive == nil {
		t.Fatalf("unexpected error parsing naive ISO timestamp: %v", err)
	}
	if naive.Location() != time.UTC || naive.Year() != 2026 || naive.Hour() != 12 || naive.Minute() != 5 {
		t.Fatalf("expected naive ISO parsed as UTC 12:05, got %v", naive)
	}

	if _, err := ParseOTXTimestamp("not-a-timestamp"); err == nil {
		t.Fatal("expected error for invalid timestamp string")
	}
}

func TestSavePulseWithResult_RecordsCollectedAtUTC(t *testing.T) {
	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	p := samplePulse()
	p.Created = "2026-12-30T18:00:00"
	p.Modified = "2026-12-31T09:15:00Z"

	before := time.Now().UTC().Add(-time.Second)
	res, err := repo.SavePulseWithResult(context.Background(), p)
	after := time.Now().UTC().Add(time.Second)
	if err != nil {
		t.Fatalf("SavePulseWithResult failed: %v", err)
	}
	if res.Outcome != PulseInserted {
		t.Fatalf("expected PulseInserted, got %s", res.Outcome)
	}
	if len(tx.queryRowCalls) != 1 {
		t.Fatalf("expected 1 pulse upsert query, got %d", len(tx.queryRowCalls))
	}
	call := tx.queryRowCalls[0]
	if !strings.Contains(call.sql, "collected_at") || !strings.Contains(call.sql, "collected_at = EXCLUDED.collected_at") {
		t.Fatalf("expected upsert SQL to insert and update collected_at, got: %s", call.sql)
	}
	if len(call.args) < 8 {
		t.Fatalf("expected at least 8 args, got %d", len(call.args))
	}
	createdArg, ok := call.args[5].(time.Time)
	if !ok || createdArg.Location() != time.UTC || createdArg.Format(time.RFC3339) != "2026-12-30T18:00:00Z" {
		t.Fatalf("expected created arg UTC time.Time 2026-12-30T18:00:00Z, got %#v", call.args[5])
	}
	collectedArg, ok := call.args[7].(time.Time)
	if !ok || collectedArg.Location() != time.UTC || collectedArg.Before(before) || collectedArg.After(after) {
		t.Fatalf("expected collected_at arg near now UTC, got %#v", call.args[7])
	}
}

func TestSavePulseWithResult_RejectsInvalidTimestamp(t *testing.T) {
	tx := &fakeTx{}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	p := samplePulse()
	p.Created = "definitely-not-a-date"
	if _, err := repo.SavePulseWithResult(context.Background(), p); err == nil {
		t.Fatal("expected error for invalid created timestamp")
	}
	if tx.commitCalls != 0 || tx.rollbackCalls != 1 {
		t.Fatalf("expected rollback without commit on invalid timestamp (commits=%d rollbacks=%d)", tx.commitCalls, tx.rollbackCalls)
	}
}

type fakeStatusDB struct {
	execCalls []queryCall
}

func (f *fakeStatusDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.execCalls = append(f.execCalls, queryCall{sql: sql, args: args})
	return pgconn.CommandTag{}, nil
}

func (f *fakeStatusDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return fakeRow{err: pgx.ErrNoRows}
}

func TestCollectionStatusRepository_PreservesLastSuccessOnFailure(t *testing.T) {
	db := &fakeStatusDB{}
	repo := NewCollectionStatusRepository(db)

	if got, err := repo.GetCollectionStatus(context.Background(), DefaultCheckpointSource); err != nil || got != nil {
		t.Fatalf("expected nil, nil when absent, got %+v, %v", got, err)
	}

	now := time.Now().UTC()
	if err := repo.MarkCollectionRunning(context.Background(), DefaultCheckpointSource, now); err != nil {
		t.Fatalf("MarkCollectionRunning failed: %v", err)
	}
	if err := repo.RecordCollectionResult(context.Background(), CollectionStatusRecord{
		Source:            DefaultCheckpointSource,
		LastRunStartedAt:  &now,
		LastRunFinishedAt: &now,
		LastStatus:        CollectionStatusError,
		LastError:         "OTX timeout",
		PulsesFetched:     10,
	}); err != nil {
		t.Fatalf("RecordCollectionResult failed: %v", err)
	}
	if len(db.execCalls) != 2 {
		t.Fatalf("expected 2 exec calls, got %d", len(db.execCalls))
	}
	sql := db.execCalls[1].sql
	if !strings.Contains(sql, "WHEN EXCLUDED.last_status = 'ok' THEN EXCLUDED.last_success_at") {
		t.Fatalf("expected SQL to preserve last_success_at across errors, got: %s", sql)
	}
	if db.execCalls[1].args[3] != nil {
		t.Fatalf("expected nil successAt arg on error, got %#v", db.execCalls[1].args[3])
	}
}
