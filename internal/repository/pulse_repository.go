
package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rollbackTimeout = 5 * time.Second

// DBTX abstracts query execution across *pgxpool.Pool, pgx.Tx, and test doubles.
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// TxBeginner abstracts starting a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// PulseRepository defines persistence operations for pulses and their indicators.
type PulseRepository interface {
	SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) error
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
func (r *PostgresPulseRepository) SavePulseWithIndicators(ctx context.Context, pulse models.Pulse) (err error) {
	if r == nil || r.db == nil {
		return errors.New("pulse repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("save pulse %s: %w", pulse.ID, err)
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin transaction for pulse %s: %w", pulse.ID, err)
	}

	defer func() {
		// Use a non-canceled context so rollback still executes if ctx timed out or was canceled.
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()

		if rbErr := tx.Rollback(rollbackCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			err = errors.Join(err, fmt.Errorf("rollback transaction for pulse %s: %w", pulse.ID, rbErr))
		}
	}()

	if err := InsertPulse(ctx, tx, pulse); err != nil {
		return err
	}

	if err := InsertIndicators(ctx, tx, pulse); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit transaction for pulse %s: %w", pulse.ID, err)
	}

	return nil
}

// InsertPulse inserts a pulse or updates its mutable fields if it already exists.
func InsertPulse(ctx context.Context, db DBTX, pulse models.Pulse) error {
	if db == nil {
		return errors.New("database executor is nil")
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
	`

	_, err := db.Exec(
		ctx,
		query,
		pulse.ID,
		pulse.Name,
		pulse.Description,
		pulse.AuthorName,
		pulse.TLP,
		pulse.Created,
		pulse.Modified,
	)
	if err != nil {
		return fmt.Errorf("insert pulse %s: %w", pulse.ID, err)
	}

	return nil
}

// InsertIndicators inserts all indicators belonging to a pulse, skipping duplicates.
func InsertIndicators(ctx context.Context, db DBTX, pulse models.Pulse) error {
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
		DO NOTHING
	`

	for _, indicator := range pulse.Indicators {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("insert indicators for pulse %s: %w", pulse.ID, err)
		}

		_, err := db.Exec(
			ctx,
			query,
			indicator.ID,
			pulse.ID,
			indicator.Indicator,
			indicator.Type,
			indicator.IsActive == 1,
			indicator.Created,
		)
		if err != nil {
			return fmt.Errorf("insert indicator %d for pulse %s: %w", indicator.ID, pulse.ID, err)
		}
	}

	return nil
}
