
package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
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

// MetadataBackfillStore inspects stored pulses that do not yet have metadata_hash populated.
type MetadataBackfillStore interface {
	GetPendingMetadataBackfill(ctx context.Context) (minModified *time.Time, pendingCount int, err error)
	ListUnbackfilledPulses(ctx context.Context, limit int) (ids []string, total int, err error)
}

// PostgresPulseRepository persists pulses and indicators using PostgreSQL transactions.
type PostgresPulseRepository struct {
	db                          TxBeginner
	SoftDeleteRemovedIndicators bool
}

var (
	_ DBTX                  = (*pgxpool.Pool)(nil)
	_ DBTX                  = (pgx.Tx)(nil)
	_ TxBeginner            = (*pgxpool.Pool)(nil)
	_ PulseRepository       = (*PostgresPulseRepository)(nil)
	_ MetadataBackfillStore = (*PostgresPulseRepository)(nil)
)

// NewPulseRepository constructs a PostgresPulseRepository backed by db with soft-deletion off by default.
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
//   - Existing pulses with newer modified timestamps, changed metadata, or changed indicators
//     are updated and their indicators upserted.
//   - When SoftDeleteRemovedIndicators is enabled, indicators absent from an updated pulse are
//     soft-deleted via removed_at instead of hard-deleted.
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

	deduped := deduplicateIndicators(pulse.Indicators)
	indicatorsHash := computeIndicatorsHash(deduped, r.SoftDeleteRemovedIndicators)
	collectedAt := time.Now().UTC()

	outcome, err := upsertPulseWithCollectedAt(ctx, tx, pulse, indicatorsHash, collectedAt)
	if err != nil {
		return result, err
	}
	result.Outcome = outcome

	if outcome != PulseUnchanged {
		if err := upsertIndicators(ctx, tx, pulse.ID, deduped); err != nil {
			return result, err
		}
		result.IndicatorsProcessed = len(deduped)

		if outcome == PulseUpdated && r.SoftDeleteRemovedIndicators {
			pruned, err := softDeleteRemovedIndicators(ctx, tx, pulse.ID, deduped)
			if err != nil {
				return result, err
			}
			result.IndicatorsPruned = pruned
		}

		if err := insertPulseOutboxEvent(ctx, tx, pulse, result); err != nil {
			return result, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("commit transaction for pulse %s: %w", pulse.ID, err)
	}

	return result, nil
}

// InsertPulse inserts a pulse or updates its mutable fields when the incoming pulse
// is newer or has changed metadata/indicators, skipping identical or older versions.
func InsertPulse(ctx context.Context, db DBTX, pulse models.Pulse) error {
	deduped := deduplicateIndicators(pulse.Indicators)
	_, err := upsertPulse(ctx, db, pulse, computeIndicatorsHash(deduped, false))
	return err
}

// GetPendingMetadataBackfill returns the oldest non-NULL modified timestamp and count
// of stored pulses that do not yet have metadata_hash populated.
func (r *PostgresPulseRepository) GetPendingMetadataBackfill(ctx context.Context) (*time.Time, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("pulse repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var minMod *time.Time
	var count int
	err := r.db.QueryRow(
		ctx,
		`SELECT MIN(modified), COUNT(*) FROM public.pulses WHERE metadata_hash IS NULL`,
	).Scan(&minMod, &count)
	if err != nil {
		return nil, 0, fmt.Errorf("query pending metadata backfill: %w", err)
	}
	return minMod, count, nil
}

// ListUnbackfilledPulses returns the total count and up to limit IDs of pulses still missing metadata_hash.
func (r *PostgresPulseRepository) ListUnbackfilledPulses(ctx context.Context, limit int) ([]string, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("pulse repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 20
	}

	var total int
	var ids []string
	err := r.db.QueryRow(
		ctx,
		`
		SELECT
			COUNT(*),
			COALESCE(ARRAY(SELECT id FROM public.pulses WHERE metadata_hash IS NULL ORDER BY id LIMIT $1), '{}')
		FROM public.pulses
		WHERE metadata_hash IS NULL
		`,
		limit,
	).Scan(&total, &ids)
	if err != nil {
		return nil, 0, fmt.Errorf("list unbackfilled pulses: %w", err)
	}
	if ids == nil {
		ids = make([]string, 0)
	}
	return ids, total, nil
}

func upsertPulse(ctx context.Context, db DBTX, pulse models.Pulse, indicatorsHash string) (PulseSaveOutcome, error) {
	return upsertPulseWithCollectedAt(ctx, db, pulse, indicatorsHash, time.Now().UTC())
}

func upsertPulseWithCollectedAt(ctx context.Context, db DBTX, pulse models.Pulse, indicatorsHash string, collectedAt time.Time) (PulseSaveOutcome, error) {
	if db == nil {
		return "", errors.New("database executor is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	} else {
		collectedAt = collectedAt.UTC()
	}

	tags := normalizeStringSlice(pulse.Tags)
	countries := normalizeStringSlice(pulse.TargetedCountries)
	industries := normalizeStringSlice(pulse.Industries)
	malware := normalizeStringSlice(pulse.MalwareFamilies)
	attackIDs := normalizeStringSlice(pulse.AttackIDs)
	adversary := strings.TrimSpace(pulse.Adversary)
	metadataHash := computeMetadataHash(tags, countries, industries, malware, attackIDs, adversary)

	createdParam, err := parseTimestampParam(pulse.Created)
	if err != nil {
		return "", fmt.Errorf("parse created timestamp for pulse %s: %w", pulse.ID, err)
	}
	modifiedParam, err := parseTimestampParam(pulse.Modified)
	if err != nil {
		return "", fmt.Errorf("parse modified timestamp for pulse %s: %w", pulse.ID, err)
	}

	query := `
		INSERT INTO pulses (
			id, name, description, author_name,
			tlp, created, modified, collected_at, indicators_hash,
			tags, targeted_countries, industries, malware_families, attack_ids, adversary, metadata_hash
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT (id)
		DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			author_name = EXCLUDED.author_name,
			tlp = EXCLUDED.tlp,
			modified = EXCLUDED.modified,
			collected_at = EXCLUDED.collected_at,
			indicators_hash = EXCLUDED.indicators_hash,
			tags = EXCLUDED.tags,
			targeted_countries = EXCLUDED.targeted_countries,
			industries = EXCLUDED.industries,
			malware_families = EXCLUDED.malware_families,
			attack_ids = EXCLUDED.attack_ids,
			adversary = EXCLUDED.adversary,
			metadata_hash = EXCLUDED.metadata_hash
		WHERE
			(pulses.modified IS NULL AND EXCLUDED.modified IS NOT NULL)
			OR (pulses.modified IS NOT NULL AND EXCLUDED.modified IS NOT NULL AND pulses.modified < EXCLUDED.modified)
			OR (
				pulses.modified IS NOT DISTINCT FROM EXCLUDED.modified
				AND (
					pulses.name IS DISTINCT FROM EXCLUDED.name
					OR pulses.description IS DISTINCT FROM EXCLUDED.description
					OR pulses.author_name IS DISTINCT FROM EXCLUDED.author_name
					OR pulses.tlp IS DISTINCT FROM EXCLUDED.tlp
					OR pulses.indicators_hash IS DISTINCT FROM EXCLUDED.indicators_hash
					OR pulses.metadata_hash IS DISTINCT FROM EXCLUDED.metadata_hash
				)
			)
		RETURNING (xmax = 0)
	`

	var inserted bool
	err = db.QueryRow(
		ctx,
		query,
		pulse.ID,
		pulse.Name,
		pulse.Description,
		pulse.AuthorName,
		pulse.TLP,
		createdParam,
		modifiedParam,
		collectedAt,
		indicatorsHash,
		tags,
		countries,
		industries,
		malware,
		attackIDs,
		adversary,
		metadataHash,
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
// updating existing indicators only when their fields actually changed or when restoring a soft-deleted row.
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
			id, pulse_id, indicator, type, is_active, created, removed_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, NULL)
		ON CONFLICT (pulse_id, id)
		DO UPDATE SET
			indicator = EXCLUDED.indicator,
			type = EXCLUDED.type,
			is_active = EXCLUDED.is_active,
			removed_at = NULL
		WHERE
			indicators.indicator IS DISTINCT FROM EXCLUDED.indicator
			OR indicators.type IS DISTINCT FROM EXCLUDED.type
			OR indicators.is_active IS DISTINCT FROM EXCLUDED.is_active
			OR indicators.removed_at IS NOT NULL
	`

	for _, indicator := range indicators {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("insert indicators for pulse %s: %w", pulseID, err)
		}

		indCreated, err := parseTimestampParam(indicator.Created)
		if err != nil {
			return fmt.Errorf("parse created timestamp for indicator %d on pulse %s: %w", indicator.ID, pulseID, err)
		}

		_, err = db.Exec(
			ctx,
			query,
			indicator.ID,
			pulseID,
			indicator.Indicator,
			indicator.Type,
			indicator.IsActive == 1,
			indCreated,
		)
		if err != nil {
			return fmt.Errorf("insert indicator %d for pulse %s: %w", indicator.ID, pulseID, err)
		}
	}

	return nil
}

func softDeleteRemovedIndicators(ctx context.Context, db DBTX, pulseID string, keep []models.Indicator) (int64, error) {
	if len(keep) == 0 {
		tag, err := db.Exec(
			ctx,
			`UPDATE indicators SET removed_at = NOW(), is_active = false WHERE pulse_id = $1 AND removed_at IS NULL`,
			pulseID,
		)
		if err != nil {
			return 0, fmt.Errorf("soft delete indicators for pulse %s: %w", pulseID, err)
		}
		return tag.RowsAffected(), nil
	}

	ids := make([]int64, len(keep))
	for i, ind := range keep {
		ids[i] = int64(ind.ID)
	}

	tag, err := db.Exec(
		ctx,
		`UPDATE indicators SET removed_at = NOW(), is_active = false WHERE pulse_id = $1 AND removed_at IS NULL AND NOT (id = ANY($2))`,
		pulseID,
		ids,
	)
	if err != nil {
		return 0, fmt.Errorf("soft delete removed indicators for pulse %s: %w", pulseID, err)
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

// computeIndicatorsHash computes a deterministic SHA-256 fingerprint of the pulse's
// deduplicated indicators and soft-delete mode. Including softDelete ensures enabling
// SOFT_DELETE_REMOVED_INDICATORS later re-processes otherwise unchanged pulses once.
func computeIndicatorsHash(indicators []models.Indicator, softDelete bool) string {
	sorted := make([]models.Indicator, len(indicators))
	copy(sorted, indicators)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "v1:soft_delete=%t\n", softDelete)
	for _, ind := range sorted {
		_, _ = fmt.Fprintf(h, "%d\x00%s\x00%s\x00%t\n", ind.ID, ind.Indicator, ind.Type, ind.IsActive == 1)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func computeMetadataHash(tags, countries, industries, malware, attackIDs []string, adversary string) string {
	h := sha256.New()
	writeGroup := func(label string, items []string) {
		sorted := make([]string, len(items))
		copy(sorted, items)
		sort.Strings(sorted)
		_, _ = fmt.Fprintf(h, "%s:", label)
		for _, item := range sorted {
			_, _ = fmt.Fprintf(h, "%s\x00", item)
		}
		_, _ = fmt.Fprint(h, "\n")
	}
	writeGroup("tags", tags)
	writeGroup("countries", countries)
	writeGroup("industries", industries)
	writeGroup("malware", malware)
	writeGroup("attack_ids", attackIDs)
	_, _ = fmt.Fprintf(h, "adversary:%s\n", adversary)
	return hex.EncodeToString(h.Sum(nil))
}

// ParseOTXTimestamp parses an OTX timestamp string into UTC time.Time.
// Empty strings return (nil, nil). Naive ISO timestamps without a timezone offset
// are interpreted as UTC rather than the PostgreSQL session timezone.
func ParseOTXTimestamp(ts string) (*time.Time, error) {
	trimmed := strings.TrimSpace(ts)
	if trimmed == "" {
		return nil, nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, fmt.Errorf("invalid OTX timestamp %q", ts)
}

func parseTimestampParam(ts string) (any, error) {
	parsed, err := ParseOTXTimestamp(ts)
	if err != nil {
		return nil, err
	}
	if parsed == nil {
		return nil, nil
	}
	return *parsed, nil
}
