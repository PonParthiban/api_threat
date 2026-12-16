package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AnalyticsSourceDB abstracts the PostgreSQL pool operations needed by AnalyticsSourceRepository.
type AnalyticsSourceDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

// AnalyticsSourceRepository loads canonical pulse and indicator snapshots from PostgreSQL
// for ingestion into ClickHouse.
type AnalyticsSourceRepository interface {
	LoadPulseBatchForAnalytics(ctx context.Context, pulseIDs []string) (models.AnalyticsBatch, error)
	ListPulseIDsAfter(ctx context.Context, afterPulseID string, limit int) ([]string, error)
}

// PostgresAnalyticsSourceRepository reads each pulse and its indicators within one consistent
// read-only snapshot transaction and stamps version from the PostgreSQL clock at load time.
type PostgresAnalyticsSourceRepository struct {
	db AnalyticsSourceDB
}

var (
	_ AnalyticsSourceDB         = (*pgxpool.Pool)(nil)
	_ AnalyticsSourceRepository = (*PostgresAnalyticsSourceRepository)(nil)
)

// NewAnalyticsSourceRepository constructs a PostgresAnalyticsSourceRepository backed by db.
func NewAnalyticsSourceRepository(db AnalyticsSourceDB) *PostgresAnalyticsSourceRepository {
	return &PostgresAnalyticsSourceRepository{db: db}
}

// ListPulseIDsAfter returns up to limit pulse IDs strictly greater than afterPulseID in deterministic order.
func (r *PostgresAnalyticsSourceRepository) ListPulseIDsAfter(ctx context.Context, afterPulseID string, limit int) ([]string, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("analytics source repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}

	rows, err := r.db.Query(
		ctx,
		`SELECT id FROM public.pulses WHERE id > $1 ORDER BY id ASC LIMIT $2`,
		afterPulseID,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list pulse IDs for analytics backfill: %w", err)
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan pulse ID for analytics backfill: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pulse IDs for analytics backfill: %w", err)
	}
	return ids, nil
}

// LoadPulseBatchForAnalytics deduplicates pulseIDs while preserving order and reads each pulse
// alongside all its indicator states (including soft-deleted rows) inside one consistent transaction.
func (r *PostgresAnalyticsSourceRepository) LoadPulseBatchForAnalytics(ctx context.Context, pulseIDs []string) (models.AnalyticsBatch, error) {
	var batch models.AnalyticsBatch
	if r == nil || r.db == nil {
		return batch, errors.New("analytics source repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(pulseIDs) == 0 {
		return batch, nil
	}

	seen := make(map[string]struct{}, len(pulseIDs))
	batch.Pulses = make([]models.PulseAnalyticsRow, 0, len(pulseIDs))

	for _, pulseID := range pulseIDs {
		if pulseID == "" {
			continue
		}
		if _, dup := seen[pulseID]; dup {
			continue
		}
		seen[pulseID] = struct{}{}

		pulseRow, indRows, found, err := r.loadOnePulseSnapshot(ctx, pulseID)
		if err != nil {
			return models.AnalyticsBatch{}, err
		}
		if !found {
			continue
		}

		batch.Pulses = append(batch.Pulses, pulseRow)
		batch.Indicators = append(batch.Indicators, indRows...)
	}

	return batch, nil
}

func (r *PostgresAnalyticsSourceRepository) loadOnePulseSnapshot(
	ctx context.Context,
	pulseID string,
) (models.PulseAnalyticsRow, []models.IndicatorAnalyticsRow, bool, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("begin repeatable read tx for pulse %s: %w", pulseID, err)
	}
	defer func() {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		_ = tx.Rollback(rbCtx)
	}()

	var (
		pulse      models.PulseAnalyticsRow
		pgNow      time.Time
		pgMicros   int64
		tags       []string
		countries  []string
		industries []string
		malware    []string
		attackIDs  []string
	)

	err = tx.QueryRow(
		ctx,
		`
		SELECT
			id,
			COALESCE(name, ''),
			COALESCE(tlp, ''),
			created,
			modified,
			tags,
			targeted_countries,
			industries,
			malware_families,
			attack_ids,
			adversary,
			NOW(),
			FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::bigint
		FROM public.pulses
		WHERE id = $1
		`,
		pulseID,
	).Scan(
		&pulse.PulseID,
		&pulse.Name,
		&pulse.TLP,
		&pulse.CreatedAt,
		&pulse.ModifiedAt,
		&tags,
		&countries,
		&industries,
		&malware,
		&attackIDs,
		&pulse.Adversary,
		&pgNow,
		&pgMicros,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.PulseAnalyticsRow{}, nil, false, nil
		}
		return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("load pulse %s for analytics: %w", pulseID, err)
	}

	if pgMicros <= 0 {
		pgMicros = pgNow.UTC().UnixMicro()
		if pgMicros <= 0 {
			pgMicros = 1
		}
	}
	version := uint64(pgMicros)
	syncedAt := pgNow.UTC()

	switch {
	case pulse.ModifiedAt != nil:
		pulse.ActivityAt = pulse.ModifiedAt.UTC()
	case pulse.CreatedAt != nil:
		pulse.ActivityAt = pulse.CreatedAt.UTC()
	default:
		pulse.ActivityAt = syncedAt
	}

	pulse.Tags = nonNilSlice(tags)
	pulse.TargetedCountries = nonNilSlice(countries)
	pulse.Industries = nonNilSlice(industries)
	pulse.MalwareFamilies = nonNilSlice(malware)
	pulse.AttackIDs = nonNilSlice(attackIDs)
	pulse.Version = version
	pulse.SyncedAt = syncedAt

	rows, err := tx.Query(
		ctx,
		`
		SELECT
			id,
			indicator,
			COALESCE(type, ''),
			created,
			(removed_at IS NOT NULL) AS is_deleted
		FROM public.indicators
		WHERE pulse_id = $1
		ORDER BY id ASC
		`,
		pulseID,
	)
	if err != nil {
		return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("load indicators for pulse %s: %w", pulseID, err)
	}

	indicators := make([]models.IndicatorAnalyticsRow, 0)
	var activeCount uint32
	for rows.Next() {
		var (
			ind       models.IndicatorAnalyticsRow
			isDeleted bool
		)
		if err := rows.Scan(&ind.IndicatorID, &ind.Indicator, &ind.Type, &ind.CreatedAt, &isDeleted); err != nil {
			rows.Close()
			return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("scan indicator for pulse %s: %w", pulseID, err)
		}
		ind.PulseID = pulseID
		ind.Version = version
		ind.SyncedAt = syncedAt
		if isDeleted {
			ind.IsDeleted = 1
		} else {
			activeCount++
		}
		indicators = append(indicators, ind)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("iterate indicators for pulse %s: %w", pulseID, err)
	}
	rows.Close()

	if err := tx.Commit(ctx); err != nil {
		return models.PulseAnalyticsRow{}, nil, false, fmt.Errorf("commit read snapshot for pulse %s: %w", pulseID, err)
	}

	pulse.IndicatorCount = activeCount
	return pulse, indicators, true, nil
}

func nonNilSlice(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}
