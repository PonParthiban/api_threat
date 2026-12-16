package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultOutboxBatchSize = 50
	maxLastErrorLen        = 1000
)

// OutboxDB abstracts pool queries and updates needed by PostgresOutboxRepository.
type OutboxDB interface {
	DBTX
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// OutboxRepository persists, claims, and tracks outbox event delivery state.
type OutboxRepository interface {
	FetchDueOutboxEvents(ctx context.Context, limit int) ([]models.OutboxEvent, error)
	MarkOutboxEventSent(ctx context.Context, id int64) error
	MarkOutboxEventFailed(ctx context.Context, id int64, errMsg string, nextAttemptAt time.Time) error
}

// PostgresOutboxRepository implements OutboxRepository backed by PostgreSQL.
type PostgresOutboxRepository struct {
	db OutboxDB
}

var (
	_ OutboxDB         = (*pgxpool.Pool)(nil)
	_ OutboxRepository = (*PostgresOutboxRepository)(nil)
)

// NewOutboxRepository constructs a PostgresOutboxRepository backed by db.
func NewOutboxRepository(db OutboxDB) *PostgresOutboxRepository {
	return &PostgresOutboxRepository{db: db}
}

func insertPulseOutboxEvent(ctx context.Context, db DBTX, pulse models.Pulse, res PulseSaveResult) error {
	var eventType string
	switch res.Outcome {
	case PulseInserted:
		eventType = models.PulseEventCreated
	case PulseUpdated:
		eventType = models.PulseEventUpdated
	default:
		return nil
	}

	eventID, err := models.NewEventID()
	if err != nil {
		return fmt.Errorf("create outbox event id for pulse %s: %w", pulse.ID, err)
	}

	now := time.Now().UTC()
	payload, err := models.MarshalPulseEventPayload(
		eventID,
		eventType,
		pulse,
		now,
		res.IndicatorsProcessed,
		res.IndicatorsPruned,
	)
	if err != nil {
		return fmt.Errorf("build outbox payload for pulse %s: %w", pulse.ID, err)
	}

	query := `
		INSERT INTO public.outbox_events (
			event_id, pulse_id, event_type, payload, created_at, next_attempt_at
		)
		VALUES ($1, $2, $3, $4::jsonb, $5, $5)
	`

	if _, err := db.Exec(ctx, query, eventID, pulse.ID, eventType, string(payload), now); err != nil {
		return fmt.Errorf("insert outbox event for pulse %s: %w", pulse.ID, err)
	}
	return nil
}

// FetchDueOutboxEvents returns up to limit pending events whose next_attempt_at is due.
// Only the earliest unsent event per pulse_id is returned so per-pulse delivery order is preserved
// across failures and retries without blocking unrelated pulses.
func (r *PostgresOutboxRepository) FetchDueOutboxEvents(ctx context.Context, limit int) ([]models.OutboxEvent, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("outbox repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = defaultOutboxBatchSize
	}

	query := `
		SELECT
			o.id,
			o.event_id,
			o.pulse_id,
			o.event_type,
			o.payload,
			o.created_at,
			o.sent_at,
			o.attempts,
			COALESCE(o.last_error, ''),
			o.next_attempt_at
		FROM public.outbox_events o
		WHERE o.sent_at IS NULL
		  AND o.next_attempt_at <= NOW()
		  AND NOT EXISTS (
			  SELECT 1
			  FROM public.outbox_events earlier
			  WHERE earlier.pulse_id = o.pulse_id
			    AND earlier.sent_at IS NULL
			    AND earlier.id < o.id
		  )
		ORDER BY o.id ASC
		LIMIT $1
	`

	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("fetch due outbox events: %w", err)
	}
	defer rows.Close()

	events := make([]models.OutboxEvent, 0)
	for rows.Next() {
		var ev models.OutboxEvent
		if err := rows.Scan(
			&ev.ID,
			&ev.EventID,
			&ev.PulseID,
			&ev.EventType,
			&ev.Payload,
			&ev.CreatedAt,
			&ev.SentAt,
			&ev.Attempts,
			&ev.LastError,
			&ev.NextAttemptAt,
		); err != nil {
			return nil, fmt.Errorf("scan outbox event: %w", err)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate outbox events: %w", err)
	}

	return events, nil
}

// MarkOutboxEventSent records broker acknowledgement for an outbox event.
func (r *PostgresOutboxRepository) MarkOutboxEventSent(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("outbox repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	_, err := r.db.Exec(
		ctx,
		`UPDATE public.outbox_events SET sent_at = NOW(), attempts = attempts + 1, last_error = NULL WHERE id = $1 AND sent_at IS NULL`,
		id,
	)
	if err != nil {
		return fmt.Errorf("mark outbox event %d sent: %w", id, err)
	}
	return nil
}

// MarkOutboxEventFailed records a failed publish attempt and schedules the next retry time.
func (r *PostgresOutboxRepository) MarkOutboxEventFailed(
	ctx context.Context,
	id int64,
	errMsg string,
	nextAttemptAt time.Time,
) error {
	if r == nil || r.db == nil {
		return errors.New("outbox repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	trimmed := strings.TrimSpace(errMsg)
	if len(trimmed) > maxLastErrorLen {
		trimmed = trimmed[:maxLastErrorLen]
	}

	_, err := r.db.Exec(
		ctx,
		`UPDATE public.outbox_events SET attempts = attempts + 1, last_error = $2, next_attempt_at = $3 WHERE id = $1 AND sent_at IS NULL`,
		id,
		trimmed,
		nextAttemptAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("mark outbox event %d failed: %w", id, err)
	}
	return nil
}
