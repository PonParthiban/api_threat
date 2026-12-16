
package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rollbackTimeout = 5 * time.Second

// PulseSaveOutcome describes how a pulse save affected PostgreSQL state.
type PulseSaveOutcome string

const (
	PulseInserted  PulseSaveOutcome = "inserted"
	PulseUpdated   PulseSaveOutcome = "updated"
	PulseUnchanged PulseSaveOutcome = "unchanged"
)

// PulseSaveResult summarizes the outcome of saving a pulse and its indicators.
type PulseSaveResult struct {
	Outcome             PulseSaveOutcome
	IndicatorsProcessed int
	IndicatorsPruned    int64
}

// DBTX abstracts query execution across *pgxpool.Pool, pgx.Tx, and test doubles.
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// TxBeginner abstracts starting a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// PulseRepository defines persistence operations for pulses and their indicators.
type PulseRepository interface {
	SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error
	SavePulseWithResult(ctx context.Context, pulse models.Pulse) (PulseSaveResult, error)
}

// PostgresPulseRepository persists pulses and indicators using PostgreSQL transactions.
type PostgresPulseRepository struct {
	db TxBeginner
}

var (
	_ DBTX            = (*pgxpool.Pool)(nil)
	_ DBTX            = (pgx.Tx)(nil)
	_ TxBeginner      = (*pgxpool.Pool)(nil)
	_ PulseRepository = (*PostgresPulseRepository)(nil)
)

// NewPulseRepository constructs a PostgresPulseRepository backed by db.
func NewPulseRepository(db TxBeginner) *PostgresPulseRepository {
	return &PostgresPulseRepository{db: db}
}

// SavePulseWithIndicators atomically inserts or updates a pulse and its indicators
// within a single PostgreSQL transaction, rolling back if any step fails.
func (r *PostgresPulseRepository) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error {
	_, err := r.SavePulseWithResult(ctx, pulse)
	return err
}

// SavePulseWithResult atomically persists a pulse with deduplication and update handling:
//   - New pulses are inserted along with their deduplicated indicators.
//   - Existing pulses with newer modified timestamps (or changed metadata) are updated,
//     their indicators are upserted, and removed indicators are pruned.
//   - Existing unchanged or older pulses are skipped without rewriting indicators.
func (r *PostgresPulseRepository) SavePulseWithResult(ctx context.Context, pulse models.Pulse) (result PulseSaveResult, err error) {
	if r == nil || r.db == nil {
		return result, errors.New("pulse repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("save pulse %s: %w", pulse.ID, err)
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return result, fmt.Errorf("begin transaction for pulse %s: %w", pulse.ID, err)
	}

	defer func() {
		// Use a non-canceled context so rollback still executes if ctx timed out or was canceled.
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()

		if rbErr := tx.Rollback(rollbackCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			err = errors.Join(err, fmt.Errorf("rollback transaction for pulse %s: %w", pulse.ID, rbErr))
		}
	}()

	outcome, err := upsertPulse(ctx, tx, pulse)
	if err != nil {
		return result, err
	}
	result.Outcome = outcome

	if outcome != PulseUnchanged {
		deduped := deduplicateIndicators(pulse.Indicators)
		if err := upsertIndicators(ctx, tx, pulse.ID, deduped); err != nil {
			return result, err
		}
		result.IndicatorsProcessed = len(deduped)

		if outcome == PulseUpdated {
			pruned, err := pruneRemovedIndicators(ctx, tx, pulse.ID, deduped)
			if err != nil {
				return result, err
			}
			result.IndicatorsPruned = pruned
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("commit transaction for pulse %s: %w", pulse.ID, err)
	}

	return result, nil
}

// InsertPulse inserts a pulse or updates its mutable fields when the incoming pulse
// is newer or has changed metadata, skipping identical or older versions.
func InsertPulse(ctx context.Context, db DBTX, pulse models.Pulse) error {
	_, err := upsertPulse(ctx, db, pulse)
	return err
}

func upsertPulse(ctx context.Context, db DBTX, pulse models.Pulse) (PulseSaveOutcome, error) {
	if db == nil {
		return "", errors.New("database executor is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	query := `
		INSERT INTO pulses (
			id, name, description, author_name,
			tlp, created, modified
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id)
		DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			author_name = EXCLUDED.author_name,
			tlp = EXCLUDED.tlp,
			modified = EXCLUDED.modified
		WHERE
			pulses.modified IS NULL
			OR (EXCLUDED.modified IS NOT NULL AND pulses.modified < EXCLUDED.modified)
			OR (
				pulses.modified IS NOT DISTINCT FROM EXCLUDED.modified
				AND (
					pulses.name IS DISTINCT FROM EXCLUDED.name
					OR pulses.description IS DISTINCT FROM EXCLUDED.description
					OR pulses.author_name IS DISTINCT FROM EXCLUDED.author_name
					OR pulses.tlp IS DISTINCT FROM EXCLUDED.tlp
				)
			)
		RETURNING (xmax = 0)
	`

	var inserted bool
	err := db.QueryRow(
		ctx,
		query,
		pulse.ID,
		pulse.Name,
		pulse.Description,
		pulse.AuthorName,
		pulse.TLP,
		nullableTimestamp(pulse.Created),
		nullableTimestamp(pulse.Modified),
	).Scan(&inserted)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PulseUnchanged, nil
		}
		return "", fmt.Errorf("insert pulse %s: %w", pulse.ID, err)
	}

	if inserted {
		return PulseInserted, nil
	}
	return PulseUpdated, nil
}

// InsertIndicators deduplicates and upserts all indicators belonging to a pulse,
// updating existing indicators only when their fields actually changed.
func InsertIndicators(ctx context.Context, db DBTX, pulse models.Pulse) error {
	return upsertIndicators(ctx, db, pulse.ID, deduplicateIndicators(pulse.Indicators))
}

func upsertIndicators(ctx context.Context, db DBTX, pulseID string, indicators []models.Indicator) error {
	if db == nil {
		return errors.New("database executor is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	query := `
		INSERT INTO indicators (
			id, pulse_id, indicator, type, is_active, created
		)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (pulse_id, id)
		DO UPDATE SET
			indicator = EXCLUDED.indicator,
			type = EXCLUDED.type,
			is_active = EXCLUDED.is_active
		WHERE
			indicators.indicator IS DISTINCT FROM EXCLUDED.indicator
			OR indicators.type IS DISTINCT FROM EXCLUDED.type
			OR indicators.is_active IS DISTINCT FROM EXCLUDED.is_active
	`

	for _, indicator := range indicators {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("insert indicators for pulse %s: %w", pulseID, err)
		}

		_, err := db.Exec(
			ctx,
			query,
			indicator.ID,
			pulseID,
			indicator.Indicator,
			indicator.Type,
			indicator.IsActive == 1,
			nullableTimestamp(indicator.Created),
		)
		if err != nil {
			return fmt.Errorf("insert indicator %d for pulse %s: %w", indicator.ID, pulseID, err)
		}
	}

	return nil
}

func pruneRemovedIndicators(ctx context.Context, db DBTX, pulseID string, keep []models.Indicator) (int64, error) {
	if len(keep) == 0 {
		tag, err := db.Exec(ctx, `DELETE FROM indicators WHERE pulse_id = $1`, pulseID)
		if err != nil {
			return 0, fmt.Errorf("prune indicators for pulse %s: %w", pulseID, err)
		}
		return tag.RowsAffected(), nil
	}

	ids := make([]int64, len(keep))
	for i, ind := range keep {
		ids[i] = int64(ind.ID)
	}

	tag, err := db.Exec(
		ctx,
		`DELETE FROM indicators WHERE pulse_id = $1 AND NOT (id = ANY($2))`,
		pulseID,
		ids,
	)
	if err != nil {
		return 0, fmt.Errorf("prune removed indicators for pulse %s: %w", pulseID, err)
	}
	return tag.RowsAffected(), nil
}

// deduplicateIndicators collapses duplicate indicator IDs within a single pulse,
// keeping the last occurrence while preserving deterministic order.
func deduplicateIndicators(indicators []models.Indicator) []models.Indicator {
	if len(indicators) <= 1 {
		return indicators
	}

	indexByID := make(map[int]int, len(indicators))
	deduped := make([]models.Indicator, 0, len(indicators))
	for _, ind := range indicators {
		if idx, exists := indexByID[ind.ID]; exists {
			deduped[idx] = ind
			continue
		}
		indexByID[ind.ID] = len(deduped)
		deduped = append(deduped, ind)
	}
	return deduped
}

func nullableTimestamp(ts string) any {
	if strings.TrimSpace(ts) == "" {
		return nil
	}
	return ts
}
