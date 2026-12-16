package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const DefaultCheckpointSource = "otx_subscribed_pulses"

// Checkpoint stores the last completed incremental collection timestamp and feature backfill state.
type Checkpoint struct {
	Source             string
	LastModifiedSince  time.Time
	SoftDeleteEnabled  bool
	MetadataBackfilled bool
}

// CheckpointRepository loads and persists collection checkpoints across restarts.
type CheckpointRepository interface {
	GetCheckpoint(ctx context.Context, source string) (*Checkpoint, error)
	SaveCheckpoint(ctx context.Context, cp Checkpoint) error
}

// PostgresCheckpointRepository stores collection checkpoints in PostgreSQL.
type PostgresCheckpointRepository struct {
	db DBTX
}

var _ CheckpointRepository = (*PostgresCheckpointRepository)(nil)

// NewCheckpointRepository constructs a PostgresCheckpointRepository backed by db.
func NewCheckpointRepository(db DBTX) *PostgresCheckpointRepository {
	return &PostgresCheckpointRepository{db: db}
}

// GetCheckpoint loads the checkpoint for source, returning (nil, nil) when none exists yet.
func (r *PostgresCheckpointRepository) GetCheckpoint(ctx context.Context, source string) (*Checkpoint, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("checkpoint repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(source) == "" {
		return nil, errors.New("checkpoint source must not be empty")
	}

	var cp Checkpoint
	err := r.db.QueryRow(
		ctx,
		`SELECT source, last_modified_since, soft_delete_enabled, metadata_backfilled FROM collector_checkpoints WHERE source = $1`,
		source,
	).Scan(&cp.Source, &cp.LastModifiedSince, &cp.SoftDeleteEnabled, &cp.MetadataBackfilled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get checkpoint %s: %w", source, err)
	}
	cp.LastModifiedSince = cp.LastModifiedSince.UTC()
	return &cp, nil
}

// SaveCheckpoint upserts the checkpoint for cp.Source.
func (r *PostgresCheckpointRepository) SaveCheckpoint(ctx context.Context, cp Checkpoint) error {
	if r == nil || r.db == nil {
		return errors.New("checkpoint repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cp.Source) == "" {
		return errors.New("checkpoint source must not be empty")
	}
	if cp.LastModifiedSince.IsZero() {
		return errors.New("checkpoint LastModifiedSince must not be zero")
	}

	_, err := r.db.Exec(
		ctx,
		`
		INSERT INTO collector_checkpoints (source, last_modified_since, soft_delete_enabled, metadata_backfilled, updated_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (source)
		DO UPDATE SET
			last_modified_since = EXCLUDED.last_modified_since,
			soft_delete_enabled = EXCLUDED.soft_delete_enabled,
			metadata_backfilled = EXCLUDED.metadata_backfilled,
			updated_at = NOW()
		`,
		cp.Source,
		cp.LastModifiedSince.UTC(),
		cp.SoftDeleteEnabled,
		cp.MetadataBackfilled,
	)
	if err != nil {
		return fmt.Errorf("save checkpoint %s: %w", cp.Source, err)
	}
	return nil
}
