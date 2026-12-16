package repository

import (
	"context"
	"errors"
	"fmt"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound indicates the requested pulse or resource does not exist.
var ErrNotFound = errors.New("not found")

// DBQuerier abstracts read-only pool operations (satisfied by *pgxpool.Pool).
type DBQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Ping(ctx context.Context) error
}

// PulseQueryRepository provides read-only queries for the REST API.
type PulseQueryRepository interface {
	Ping(ctx context.Context) error
	ListPulses(ctx context.Context, limit, offset int) ([]models.PulseRecord, int, error)
	GetPulseByID(ctx context.Context, id string) (models.PulseRecord, error)
	ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) ([]models.IndicatorRecord, int, error)
	FindPulsesByIndicatorValue(ctx context.Context, value string, limit, offset int) ([]models.IndicatorPulseMatch, int, error)
}

// PostgresPulseQueryRepository executes parameterized read-only queries against PostgreSQL.
type PostgresPulseQueryRepository struct {
	db DBQuerier
}

var (
	_ DBQuerier            = (*pgxpool.Pool)(nil)
	_ PulseQueryRepository = (*PostgresPulseQueryRepository)(nil)
)

// NewPulseQueryRepository constructs a PostgresPulseQueryRepository backed by db.
func NewPulseQueryRepository(db DBQuerier) *PostgresPulseQueryRepository {
	return &PostgresPulseQueryRepository{db: db}
}

// Ping verifies PostgreSQL connectivity.
func (r *PostgresPulseQueryRepository) Ping(ctx context.Context) error {
	if r == nil || r.db == nil {
		return errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return r.db.Ping(ctx)
}

// ListPulses returns paginated pulses ordered by newest modified timestamp first.
func (r *PostgresPulseQueryRepository) ListPulses(ctx context.Context, limit, offset int) ([]models.PulseRecord, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var total int
	if err := r.db.QueryRow(ctx, `SELECT COUNT(*) FROM public.pulses`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pulses: %w", err)
	}

	rows, err := r.db.Query(
		ctx,
		`
		SELECT
			p.id,
			COALESCE(p.name, ''),
			COALESCE(p.description, ''),
			COALESCE(p.author_name, ''),
			COALESCE(p.tlp, ''),
			p.created,
			p.modified,
			COUNT(i.id) FILTER (WHERE i.removed_at IS NULL) AS indicator_count
		FROM public.pulses p
		LEFT JOIN public.indicators i ON i.pulse_id = p.id
		GROUP BY p.id
		ORDER BY p.modified DESC NULLS LAST, p.id DESC
		LIMIT $1 OFFSET $2
		`,
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list pulses: %w", err)
	}
	defer rows.Close()

	results := make([]models.PulseRecord, 0)
	for rows.Next() {
		var rec models.PulseRecord
		if err := rows.Scan(
			&rec.ID,
			&rec.Name,
			&rec.Description,
			&rec.AuthorName,
			&rec.TLP,
			&rec.Created,
			&rec.Modified,
			&rec.IndicatorCount,
		); err != nil {
			return nil, 0, fmt.Errorf("scan pulse row: %w", err)
		}
		results = append(results, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate pulse rows: %w", err)
	}

	return results, total, nil
}

// GetPulseByID fetches a single pulse and its active indicator count, returning ErrNotFound if absent.
func (r *PostgresPulseQueryRepository) GetPulseByID(ctx context.Context, id string) (models.PulseRecord, error) {
	if r == nil || r.db == nil {
		return models.PulseRecord{}, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var rec models.PulseRecord
	err := r.db.QueryRow(
		ctx,
		`
		SELECT
			p.id,
			COALESCE(p.name, ''),
			COALESCE(p.description, ''),
			COALESCE(p.author_name, ''),
			COALESCE(p.tlp, ''),
			p.created,
			p.modified,
			COUNT(i.id) FILTER (WHERE i.removed_at IS NULL) AS indicator_count
		FROM public.pulses p
		LEFT JOIN public.indicators i ON i.pulse_id = p.id
		WHERE p.id = $1
		GROUP BY p.id
		`,
		id,
	).Scan(
		&rec.ID,
		&rec.Name,
		&rec.Description,
		&rec.AuthorName,
		&rec.TLP,
		&rec.Created,
		&rec.Modified,
		&rec.IndicatorCount,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.PulseRecord{}, ErrNotFound
		}
		return models.PulseRecord{}, fmt.Errorf("get pulse %s: %w", id, err)
	}
	return rec, nil
}

// ListPulseIndicators returns paginated non-deleted indicators for pulseID, or ErrNotFound if the pulse does not exist.
func (r *PostgresPulseQueryRepository) ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) ([]models.IndicatorRecord, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var exists bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.pulses WHERE id = $1)`, pulseID).Scan(&exists); err != nil {
		return nil, 0, fmt.Errorf("check pulse %s existence: %w", pulseID, err)
	}
	if !exists {
		return nil, 0, ErrNotFound
	}

	var total int
	if err := r.db.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1 AND removed_at IS NULL`,
		pulseID,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count indicators for pulse %s: %w", pulseID, err)
	}

	rows, err := r.db.Query(
		ctx,
		`
		SELECT
			id,
			pulse_id,
			indicator,
			COALESCE(type, ''),
			COALESCE(is_active, false),
			created
		FROM public.indicators
		WHERE pulse_id = $1 AND removed_at IS NULL
		ORDER BY id ASC
		LIMIT $2 OFFSET $3
		`,
		pulseID,
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list indicators for pulse %s: %w", pulseID, err)
	}
	defer rows.Close()

	results := make([]models.IndicatorRecord, 0)
	for rows.Next() {
		var rec models.IndicatorRecord
		if err := rows.Scan(
			&rec.ID,
			&rec.PulseID,
			&rec.Indicator,
			&rec.Type,
			&rec.IsActive,
			&rec.Created,
		); err != nil {
			return nil, 0, fmt.Errorf("scan indicator row: %w", err)
		}
		results = append(results, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate indicator rows: %w", err)
	}

	return results, total, nil
}

// FindPulsesByIndicatorValue performs an exact lookup on non-deleted indicators matching value
// and returns each match alongside its owning pulse, ordered newest modified first.
func (r *PostgresPulseQueryRepository) FindPulsesByIndicatorValue(ctx context.Context, value string, limit, offset int) ([]models.IndicatorPulseMatch, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var total int
	if err := r.db.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM public.indicators WHERE indicator = $1 AND removed_at IS NULL`,
		value,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count indicator matches: %w", err)
	}

	rows, err := r.db.Query(
		ctx,
		`
		SELECT
			i.id,
			i.pulse_id,
			i.indicator,
			COALESCE(i.type, ''),
			COALESCE(i.is_active, false),
			i.created,
			p.id,
			COALESCE(p.name, ''),
			COALESCE(p.description, ''),
			COALESCE(p.author_name, ''),
			COALESCE(p.tlp, ''),
			p.created,
			p.modified,
			(SELECT COUNT(*) FROM public.indicators i2 WHERE i2.pulse_id = p.id AND i2.removed_at IS NULL) AS indicator_count
		FROM public.indicators i
		JOIN public.pulses p ON p.id = i.pulse_id
		WHERE i.indicator = $1 AND i.removed_at IS NULL
		ORDER BY p.modified DESC NULLS LAST, p.id DESC, i.id ASC
		LIMIT $2 OFFSET $3
		`,
		value,
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("find pulses by indicator: %w", err)
	}
	defer rows.Close()

	results := make([]models.IndicatorPulseMatch, 0)
	for rows.Next() {
		var m models.IndicatorPulseMatch
		if err := rows.Scan(
			&m.Indicator.ID,
			&m.Indicator.PulseID,
			&m.Indicator.Indicator,
			&m.Indicator.Type,
			&m.Indicator.IsActive,
			&m.Indicator.Created,
			&m.Pulse.ID,
			&m.Pulse.Name,
			&m.Pulse.Description,
			&m.Pulse.AuthorName,
			&m.Pulse.TLP,
			&m.Pulse.Created,
			&m.Pulse.Modified,
			&m.Pulse.IndicatorCount,
		); err != nil {
			return nil, 0, fmt.Errorf("scan indicator match row: %w", err)
		}
		results = append(results, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate indicator match rows: %w", err)
	}

	return results, total, nil
}
