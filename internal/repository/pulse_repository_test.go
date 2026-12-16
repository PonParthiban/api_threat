package repository

import (
	"context"
	"errors"
	"strings"
	"testing"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type execCall struct {
	sql  string
	args []any
}

type fakeTx struct {
	pgx.Tx
	execFn         func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	commitErr      error
	rollbackErr    error
	execCalls      []execCall
	commitCalls    int
	rollbackCalls  int
	rollbackCtxErr error
	closed         bool
}

func (f *fakeTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	f.execCalls = append(f.execCalls, execCall{sql: sql, args: arguments})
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
	if err := repo.SavePulseWithIndicators(context.Background(), pulse); err != nil {
		t.Fatalf("expected nil error, got %v", err)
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
	if len(tx.execCalls) != 3 {
		t.Fatalf("expected 3 Exec calls (1 pulse + 2 indicators), got %d", len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "INSERT INTO pulses") {
		t.Fatalf("expected first query to insert pulse, got %s", tx.execCalls[0].sql)
	}
	if !strings.Contains(tx.execCalls[1].sql, "INSERT INTO indicators") {
		t.Fatalf("expected second query to insert indicator, got %s", tx.execCalls[1].sql)
	}
	if isActive, ok := tx.execCalls[1].args[4].(bool); !ok || !isActive {
		t.Fatalf("expected first indicator is_active=true, got %v", tx.execCalls[1].args[4])
	}
	if isActive, ok := tx.execCalls[2].args[4].(bool); !ok || isActive {
		t.Fatalf("expected second indicator is_active=false, got %v", tx.execCalls[2].args[4])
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
	if len(tx.execCalls) != 1 {
		t.Fatalf("expected 1 Exec call, got %d", len(tx.execCalls))
	}
	if tx.commitCalls != 1 {
		t.Fatalf("expected 1 Commit call, got %d", tx.commitCalls)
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
	if len(tx.execCalls) != 0 || tx.commitCalls != 0 || tx.rollbackCalls != 0 {
		t.Fatalf("expected no tx operations when Begin fails")
	}
}

func TestSavePulseWithIndicators_InsertPulseError_RollsBack(t *testing.T) {
	insertErr := errors.New("pulse constraint error")
	tx := &fakeTx{
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, insertErr
		},
	}
	pool := &fakeTxBeginner{tx: tx}
	repo := NewPulseRepository(pool)

	err := repo.SavePulseWithIndicators(context.Background(), samplePulse())
	if !errors.Is(err, insertErr) {
		t.Fatalf("expected error wrapping %v, got %v", insertErr, err)
	}
	if len(tx.execCalls) != 1 {
		t.Fatalf("expected 1 Exec call before aborting, got %d", len(tx.execCalls))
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
			if callCount == 3 {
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
	if len(tx.execCalls) != 3 {
		t.Fatalf("expected failure on 3rd Exec call, got %d calls", len(tx.execCalls))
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
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, insertErr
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

	callCount := 0
	tx := &fakeTx{
		execFn: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			callCount++
			if callCount == 1 {
				// Simulate context cancellation after pulse insert succeeds.
				cancel()
			}
			return pgconn.CommandTag{}, nil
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
	if err := InsertPulse(context.Background(), nil, samplePulse()); err == nil {
		t.Fatal("expected error for nil DBTX in InsertPulse")
	}
	if err := InsertIndicators(context.Background(), nil, samplePulse()); err == nil {
		t.Fatal("expected error for nil DBTX in InsertIndicators")
	}
}
