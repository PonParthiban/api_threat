package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	CollectionStatusIdle    = "idle"
	CollectionStatusRunning = "running"
	CollectionStatusOK      = "ok"
	CollectionStatusError   = "error"
)

// CollectionStatusRecord stores durable collection execution metadata in PostgreSQL.
type CollectionStatusRecord struct {
	Source            string
	LastRunStartedAt  *time.Time
	LastRunFinishedAt *time.Time
	LastSuccessAt     *time.Time
	LastStatus        string
	LastError         string
	PulsesFetched     int
	PulsesInserted    int
	PulsesUpdated     int
	PulsesUnchanged   int
	PulsesFailed      int
	UpdatedAt         time.Time
}

// CollectionStatusRepository persists and reads collection status across restarts and processes.
type CollectionStatusRepository interface {
	GetCollectionStatus(ctx context.Context, source string) (*CollectionStatusRecord, error)
	MarkCollectionRunning(ctx context.Context, source string, startedAt time.Time) error
	RecordCollectionResult(ctx context.Context, rec CollectionStatusRecord) error
}

// PostgresCollectionStatusRepository stores collection status rows in public.collection_status.
type PostgresCollectionStatusRepository struct {
	db DBTX
}

var _ CollectionStatusRepository = (*PostgresCollectionStatusRepository)(nil)

// NewCollectionStatusRepository constructs a PostgresCollectionStatusRepository backed by db.
func NewCollectionStatusRepository(db DBTX) *PostgresCollectionStatusRepository {
	return &PostgresCollectionStatusRepository{db: db}
}

// GetCollectionStatus fetches the durable status row for source, returning (nil, nil) if absent.
func (r *PostgresCollectionStatusRepository) GetCollectionStatus(ctx context.Context, source string) (*CollectionStatusRecord, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("collection status repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = DefaultCheckpointSource
	}

	var rec CollectionStatusRecord
	err := r.db.QueryRow(
		ctx,
		`
		SELECT
			source,
			last_run_started_at,
			last_run_finished_at,
			last_success_at,
			COALESCE(last_status, 'idle'),
			COALESCE(last_error, ''),
			pulses_fetched,
			pulses_inserted,
			pulses_updated,
			pulses_unchanged,
			pulses_failed,
			updated_at
		FROM public.collection_status
		WHERE source = $1
		`,
		source,
	).Scan(
		&rec.Source,
		&rec.LastRunStartedAt,
		&rec.LastRunFinishedAt,
		&rec.LastSuccessAt,
		&rec.LastStatus,
		&rec.LastError,
		&rec.PulsesFetched,
		&rec.PulsesInserted,
		&rec.PulsesUpdated,
		&rec.PulsesUnchanged,
		&rec.PulsesFailed,
		&rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get collection status %s: %w", source, err)
	}
	return &rec, nil
}

// MarkCollectionRunning records that a collection run has started while preserving last_success_at.
func (r *PostgresCollectionStatusRepository) MarkCollectionRunning(ctx context.Context, source string, startedAt time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("collection status repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = DefaultCheckpointSource
	}
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	} else {
		startedAt = startedAt.UTC()
	}

	_, err := r.db.Exec(
		ctx,
		`
		INSERT INTO public.collection_status (source, last_run_started_at, last_status, updated_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (source)
		DO UPDATE SET
			last_run_started_at = EXCLUDED.last_run_started_at,
			last_status = EXCLUDED.last_status,
			updated_at = NOW()
		`,
		source,
		startedAt,
		CollectionStatusRunning,
	)
	if err != nil {
		return fmt.Errorf("mark collection running %s: %w", source, err)
	}
	return nil
}

// RecordCollectionResult persists the completed run outcome. last_success_at is updated only when
// rec.LastStatus == CollectionStatusOK, preserving the previous successful sync time across failures.
func (r *PostgresCollectionStatusRepository) RecordCollectionResult(ctx context.Context, rec CollectionStatusRecord) error {
	if r == nil || r.db == nil {
		return errors.New("collection status repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	source := strings.TrimSpace(rec.Source)
	if source == "" {
		source = DefaultCheckpointSource
	}
	status := strings.TrimSpace(rec.LastStatus)
	if status != CollectionStatusOK && status != CollectionStatusError && status != CollectionStatusRunning && status != CollectionStatusIdle {
		status = CollectionStatusError
	}

	var finishedAt time.Time
	if rec.LastRunFinishedAt != nil && !rec.LastRunFinishedAt.IsZero() {
		finishedAt = rec.LastRunFinishedAt.UTC()
	} else {
		finishedAt = time.Now().UTC()
	}

	var startedAt any
	if rec.LastRunStartedAt != nil && !rec.LastRunStartedAt.IsZero() {
		startedAt = rec.LastRunStartedAt.UTC()
	}

	var successAt any
	if status == CollectionStatusOK {
		if rec.LastSuccessAt != nil && !rec.LastSuccessAt.IsZero() {
			successAt = rec.LastSuccessAt.UTC()
		} else {
			successAt = finishedAt
		}
	}

	lastErr := strings.TrimSpace(rec.LastError)
	if len(lastErr) > 1000 {
		lastErr = lastErr[:1000]
	}

	_, err := r.db.Exec(
		ctx,
		`
		INSERT INTO public.collection_status (
			source,
			last_run_started_at,
			last_run_finished_at,
			last_success_at,
			last_status,
			last_error,
			pulses_fetched,
			pulses_inserted,
			pulses_updated,
			pulses_unchanged,
			pulses_failed,
			updated_at
		)
		VALUES ($1, COALESCE($2, $3), $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
		ON CONFLICT (source)
		DO UPDATE SET
			last_run_started_at = COALESCE(EXCLUDED.last_run_started_at, public.collection_status.last_run_started_at),
			last_run_finished_at = EXCLUDED.last_run_finished_at,
			last_success_at = CASE
				WHEN EXCLUDED.last_status = 'ok' THEN EXCLUDED.last_success_at
				ELSE public.collection_status.last_success_at
			END,
			last_status = EXCLUDED.last_status,
			last_error = EXCLUDED.last_error,
			pulses_fetched = EXCLUDED.pulses_fetched,
			pulses_inserted = EXCLUDED.pulses_inserted,
			pulses_updated = EXCLUDED.pulses_updated,
			pulses_unchanged = EXCLUDED.pulses_unchanged,
			pulses_failed = EXCLUDED.pulses_failed,
			updated_at = NOW()
		`,
		source,
		startedAt,
		finishedAt,
		successAt,
		status,
		lastErr,
		rec.PulsesFetched,
		rec.PulsesInserted,
		rec.PulsesUpdated,
		rec.PulsesUnchanged,
		rec.PulsesFailed,
	)
	if err != nil {
		return fmt.Errorf("record collection result %s: %w", source, err)
	}
	return nil
}
