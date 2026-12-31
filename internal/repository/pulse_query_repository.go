package repository

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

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
	ListPulses(ctx context.Context, filters models.PulseFilterParams, limit, offset int) ([]models.PulseRecord, int, error)
	GetPulseByID(ctx context.Context, id string) (models.PulseRecord, error)
	GetPulseFilterOptions(ctx context.Context) (models.PulseFilterOptions, error)
	ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) ([]models.IndicatorRecord, int, error)
	FindPulsesByIndicatorValue(ctx context.Context, value string, limit, offset int) ([]models.IndicatorPulseMatch, int, error)
	GetIndicatorSummary(ctx context.Context, value string) (models.IndicatorLookupSummary, error)
	GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error)
	FindRelatedPulses(ctx context.Context, pulseID string, limit int) ([]models.RelatedPulseMatch, error)
}

// PostgresPulseQueryRepository executes parameterized read-only queries against PostgreSQL.
type PostgresPulseQueryRepository struct {
	db DBQuerier
}

// PulseCounter is an optional extension implemented by repositories that support
// lightweight exact pulse counting without fetching pulse rows or joining indicators.
type PulseCounter interface {
	CountPulses(ctx context.Context, filters models.PulseFilterParams) (int, error)
}

var (
	_ DBQuerier            = (*pgxpool.Pool)(nil)
	_ PulseQueryRepository = (*PostgresPulseQueryRepository)(nil)
	_ PulseCounter         = (*PostgresPulseQueryRepository)(nil)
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

// CountPulses returns the exact number of stored pulses matching filters using a single
// parameterized SELECT COUNT(*) query against public.pulses.
func (r *PostgresPulseQueryRepository) CountPulses(ctx context.Context, filters models.PulseFilterParams) (int, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	whereSQL, args := buildPulseFilterWhere(filters)
	var total int
	countSQL := `SELECT COUNT(*) FROM public.pulses p` + whereSQL
	if err := r.db.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count pulses: %w", err)
	}
	return total, nil
}

// ListPulses returns filtered, paginated pulses ordered by newest modified timestamp first.
func (r *PostgresPulseQueryRepository) ListPulses(ctx context.Context, filters models.PulseFilterParams, limit, offset int) ([]models.PulseRecord, int, error) {
	if r == nil || r.db == nil {
		return nil, 0, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	whereSQL, args := buildPulseFilterWhere(filters)

	var total int
	countSQL := `SELECT COUNT(*) FROM public.pulses p` + whereSQL
	if err := r.db.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pulses: %w", err)
	}

	limitParam := len(args) + 1
	offsetParam := len(args) + 2
	queryArgs := append(append([]any{}, args...), limit, offset)

	listSQL := fmt.Sprintf(`
		SELECT
			p.id,
			COALESCE(p.name, ''),
			COALESCE(p.description, ''),
			COALESCE(p.author_name, ''),
			COALESCE(p.tlp, ''),
			p.created,
			p.modified,
			p.collected_at,
			COUNT(i.id) FILTER (WHERE i.removed_at IS NULL) AS indicator_count,
			p.tags,
			p.targeted_countries,
			p.industries,
			p.malware_families,
			p.attack_ids,
			COALESCE(p.adversary, '')
		FROM public.pulses p
		LEFT JOIN public.indicators i ON i.pulse_id = p.id
		%s
		GROUP BY p.id
		ORDER BY p.modified DESC NULLS LAST, p.id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, limitParam, offsetParam)

	rows, err := r.db.Query(ctx, listSQL, queryArgs...)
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
			&rec.CollectedAt,
			&rec.IndicatorCount,
			&rec.Tags,
			&rec.TargetedCountries,
			&rec.Industries,
			&rec.MalwareFamilies,
			&rec.AttackIDs,
			&rec.Adversary,
		); err != nil {
			return nil, 0, fmt.Errorf("scan pulse row: %w", err)
		}
		ensurePulseRecordSlices(&rec)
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
			p.collected_at,
			COUNT(i.id) FILTER (WHERE i.removed_at IS NULL) AS indicator_count,
			p.tags,
			p.targeted_countries,
			p.industries,
			p.malware_families,
			p.attack_ids,
			COALESCE(p.adversary, '')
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
		&rec.CollectedAt,
		&rec.IndicatorCount,
		&rec.Tags,
		&rec.TargetedCountries,
		&rec.Industries,
		&rec.MalwareFamilies,
		&rec.AttackIDs,
		&rec.Adversary,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return models.PulseRecord{}, ErrNotFound
		}
		return models.PulseRecord{}, fmt.Errorf("get pulse %s: %w", id, err)
	}
	ensurePulseRecordSlices(&rec)
	return rec, nil
}

// GetPulseFilterOptions returns distinct case-normalized filter values with pulse counts.
func (r *PostgresPulseQueryRepository) GetPulseFilterOptions(ctx context.Context) (models.PulseFilterOptions, error) {
	if r == nil || r.db == nil {
		return models.PulseFilterOptions{}, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	tags, err := r.queryArrayFilterOptions(ctx, "tags")
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	countries, err := r.queryArrayFilterOptions(ctx, "targeted_countries")
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	industries, err := r.queryArrayFilterOptions(ctx, "industries")
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	indTypes, err := r.queryIndicatorTypeOptions(ctx)
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	malware, err := r.queryArrayFilterOptions(ctx, "malware_families")
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	cves, err := r.queryCVEFilterOptions(ctx)
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	attackIDs, err := r.queryAttackIDFilterOptions(ctx)
	if err != nil {
		return models.PulseFilterOptions{}, err
	}
	authors, err := r.queryAuthorOptions(ctx)
	if err != nil {
		return models.PulseFilterOptions{}, err
	}

	return models.PulseFilterOptions{
		Tags:            tags,
		Countries:       countries,
		Industries:      industries,
		IndicatorTypes:  indTypes,
		MalwareFamilies: malware,
		CVEs:            cves,
		AttackIDs:       attackIDs,
		Authors:         authors,
	}, nil
}

func (r *PostgresPulseQueryRepository) queryArrayFilterOptions(ctx context.Context, column string) ([]models.FilterOption, error) {
	// Whitelist allowed column names so query construction never interpolates user input.
	switch column {
	case "tags", "targeted_countries", "industries", "malware_families":
	default:
		return nil, fmt.Errorf("unsupported filter column %q", column)
	}

	query := fmt.Sprintf(`
		SELECT LOWER(TRIM(val)) AS value, COUNT(DISTINCT p.id) AS pulse_count
		FROM public.pulses p, unnest(p.%s) AS val
		WHERE TRIM(val) <> ''
		GROUP BY LOWER(TRIM(val))
		ORDER BY value ASC
	`, column)

	return r.scanFilterOptions(ctx, query, column)
}

func (r *PostgresPulseQueryRepository) queryAttackIDFilterOptions(ctx context.Context) ([]models.FilterOption, error) {
	query := `
		SELECT UPPER(TRIM(val)) AS value, COUNT(DISTINCT p.id) AS pulse_count
		FROM public.pulses p, unnest(p.attack_ids) AS val
		WHERE TRIM(val) <> ''
		GROUP BY UPPER(TRIM(val))
		ORDER BY pulse_count DESC, value ASC
		LIMIT 200
	`
	return r.scanFilterOptions(ctx, query, "attack_ids")
}

func (r *PostgresPulseQueryRepository) queryCVEFilterOptions(ctx context.Context) ([]models.FilterOption, error) {
	query := `
		SELECT val AS value, COUNT(DISTINCT pulse_id) AS pulse_count
		FROM (
			SELECT pulse_id, UPPER(TRIM(indicator)) AS val
			FROM public.indicators
			WHERE removed_at IS NULL
			  AND (LOWER(TRIM(COALESCE(type, ''))) = 'cve' OR indicator ~* '^CVE-[0-9]{4}-[0-9]{4,7}$')
			UNION
			SELECT p.id AS pulse_id, UPPER(TRIM(t)) AS val
			FROM public.pulses p, unnest(p.tags) AS t
			WHERE t ~* '^CVE-[0-9]{4}-[0-9]{4,7}$'
		) cve_refs
		WHERE val <> ''
		GROUP BY val
		ORDER BY pulse_count DESC, val ASC
		LIMIT 200
	`
	return r.scanFilterOptions(ctx, query, "cves")
}

func (r *PostgresPulseQueryRepository) queryAuthorOptions(ctx context.Context) ([]models.FilterOption, error) {
	query := `
		SELECT MIN(TRIM(author_name)) AS value, COUNT(*) AS pulse_count
		FROM public.pulses
		WHERE TRIM(COALESCE(author_name, '')) <> ''
		GROUP BY LOWER(TRIM(author_name))
		ORDER BY pulse_count DESC, value ASC
		LIMIT 100
	`
	return r.scanFilterOptions(ctx, query, "authors")
}

func (r *PostgresPulseQueryRepository) queryIndicatorTypeOptions(ctx context.Context) ([]models.FilterOption, error) {
	query := `
		SELECT LOWER(TRIM(type)) AS value, COUNT(DISTINCT pulse_id) AS pulse_count
		FROM public.indicators
		WHERE removed_at IS NULL AND type IS NOT NULL AND TRIM(type) <> ''
		GROUP BY LOWER(TRIM(type))
		ORDER BY value ASC
	`
	return r.scanFilterOptions(ctx, query, "indicator_types")
}

func (r *PostgresPulseQueryRepository) scanFilterOptions(ctx context.Context, query, label string) ([]models.FilterOption, error) {
	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list filter options for %s: %w", label, err)
	}
	defer rows.Close()

	options := make([]models.FilterOption, 0)
	for rows.Next() {
		var opt models.FilterOption
		if err := rows.Scan(&opt.Value, &opt.Count); err != nil {
			return nil, fmt.Errorf("scan filter option for %s: %w", label, err)
		}
		options = append(options, opt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate filter options for %s: %w", label, err)
	}
	return options, nil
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
			p.collected_at,
			(SELECT COUNT(*) FROM public.indicators i2 WHERE i2.pulse_id = p.id AND i2.removed_at IS NULL) AS indicator_count,
			p.tags,
			p.targeted_countries,
			p.industries,
			p.malware_families,
			p.attack_ids,
			COALESCE(p.adversary, '')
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
			&m.Pulse.CollectedAt,
			&m.Pulse.IndicatorCount,
			&m.Pulse.Tags,
			&m.Pulse.TargetedCountries,
			&m.Pulse.Industries,
			&m.Pulse.MalwareFamilies,
			&m.Pulse.AttackIDs,
			&m.Pulse.Adversary,
		); err != nil {
			return nil, 0, fmt.Errorf("scan indicator match row: %w", err)
		}
		ensurePulseRecordSlices(&m.Pulse)
		results = append(results, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate indicator match rows: %w", err)
	}

	return results, total, nil
}

func buildPulseFilterWhere(filters models.PulseFilterParams) (string, []any) {
	var clauses []string
	var args []any

	if search := strings.TrimSpace(filters.Search); search != "" {
		args = append(args, "%"+escapeLikePattern(search)+"%")
		pNum := len(args)
		clauses = append(clauses, fmt.Sprintf(
			`(COALESCE(p.name, '') ILIKE $%d ESCAPE '\' OR COALESCE(p.description, '') ILIKE $%d ESCAPE '\')`,
			pNum,
			pNum,
		))
	}
	if tag := strings.TrimSpace(filters.Tag); tag != "" {
		args = append(args, tag)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM unnest(p.tags) AS t WHERE LOWER(TRIM(t)) = LOWER($%d))",
			len(args),
		))
	}
	if country := strings.TrimSpace(filters.Country); country != "" {
		args = append(args, country)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM unnest(p.targeted_countries) AS c WHERE LOWER(TRIM(c)) = LOWER($%d))",
			len(args),
		))
	}
	if industry := strings.TrimSpace(filters.Industry); industry != "" {
		args = append(args, industry)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM unnest(p.industries) AS ind WHERE LOWER(TRIM(ind)) = LOWER($%d))",
			len(args),
		))
	}
	if indType := strings.TrimSpace(filters.IndicatorType); indType != "" {
		args = append(args, indType)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM public.indicators it WHERE it.pulse_id = p.id AND it.removed_at IS NULL AND LOWER(TRIM(it.type)) = LOWER($%d))",
			len(args),
		))
	}
	if filters.ModifiedFrom != nil {
		args = append(args, filters.ModifiedFrom.UTC())
		clauses = append(clauses, fmt.Sprintf("p.modified >= $%d", len(args)))
	}
	if filters.ModifiedTo != nil {
		args = append(args, filters.ModifiedTo.UTC())
		clauses = append(clauses, fmt.Sprintf("p.modified <= $%d", len(args)))
	}
	if filters.CollectedFrom != nil {
		args = append(args, filters.CollectedFrom.UTC())
		clauses = append(clauses, fmt.Sprintf("p.collected_at >= $%d", len(args)))
	}
	if filters.CollectedTo != nil {
		args = append(args, filters.CollectedTo.UTC())
		clauses = append(clauses, fmt.Sprintf("p.collected_at <= $%d", len(args)))
	}
	if filters.HasMalware {
		clauses = append(clauses, "COALESCE(array_length(p.malware_families, 1), 0) > 0")
	}
	if malware := strings.TrimSpace(filters.Malware); malware != "" {
		args = append(args, malware)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM unnest(p.malware_families) AS mf WHERE LOWER(TRIM(mf)) = LOWER($%d))",
			len(args),
		))
	}
	if cve := strings.TrimSpace(filters.CVE); cve != "" {
		args = append(args, cve)
		clauses = append(clauses, fmt.Sprintf(
			`(EXISTS (SELECT 1 FROM unnest(p.tags) AS ct WHERE LOWER(TRIM(ct)) = LOWER($%d)) OR EXISTS (SELECT 1 FROM public.indicators ci WHERE ci.pulse_id = p.id AND ci.removed_at IS NULL AND LOWER(TRIM(ci.indicator)) = LOWER($%d)))`,
			len(args),
			len(args),
		))
	}
	if atk := strings.TrimSpace(filters.AttackID); atk != "" {
		args = append(args, atk)
		clauses = append(clauses, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM unnest(p.attack_ids) AS ak WHERE LOWER(TRIM(ak)) = LOWER($%d))",
			len(args),
		))
	}
	if author := strings.TrimSpace(filters.Author); author != "" {
		args = append(args, author)
		clauses = append(clauses, fmt.Sprintf(
			"LOWER(TRIM(COALESCE(p.author_name, ''))) = LOWER($%d)",
			len(args),
		))
	}

	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// FindRelatedPulses finds related pulses sharing active IOCs, malware families, CVEs, or ATT&CK IDs,
// strictly excluding pulseID itself and explaining every shared signal cleanly.
func (r *PostgresPulseQueryRepository) FindRelatedPulses(ctx context.Context, pulseID string, limit int) ([]models.RelatedPulseMatch, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var exists bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.pulses WHERE id = $1)`, pulseID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check pulse %s existence: %w", pulseID, err)
	}
	if !exists {
		return nil, ErrNotFound
	}

	rows, err := r.db.Query(
		ctx,
		`
		WITH target AS (
			SELECT id, tags, malware_families, attack_ids
			FROM public.pulses
			WHERE id = $1
		),
		target_iocs AS (
			SELECT DISTINCT indicator
			FROM public.indicators
			WHERE pulse_id = $1
			  AND removed_at IS NULL
			  AND LOWER(TRIM(COALESCE(type, ''))) <> 'cve'
			  AND indicator !~* '^CVE-[0-9]{4}-[0-9]{4,7}$'
			  AND TRIM(indicator) <> ''
		),
		target_malware AS (
			SELECT DISTINCT LOWER(TRIM(m)) AS val
			FROM target, unnest(target.malware_families) AS m
			WHERE TRIM(m) <> ''
		),
		target_attack AS (
			SELECT DISTINCT UPPER(TRIM(a)) AS val
			FROM target, unnest(target.attack_ids) AS a
			WHERE TRIM(a) <> ''
		),
		target_cves AS (
			SELECT DISTINCT UPPER(TRIM(indicator)) AS val
			FROM public.indicators
			WHERE pulse_id = $1
			  AND removed_at IS NULL
			  AND (LOWER(TRIM(COALESCE(type, ''))) = 'cve' OR indicator ~* '^CVE-[0-9]{4}-[0-9]{4,7}$')
			UNION
			SELECT DISTINCT UPPER(TRIM(tg)) AS val
			FROM target, unnest(target.tags) AS tg
			WHERE tg ~* '^CVE-[0-9]{4}-[0-9]{4,7}$'
		),
		ioc_overlap AS (
			SELECT
				i2.pulse_id,
				COUNT(DISTINCT i2.indicator)::int AS shared_ioc_count,
				(ARRAY_AGG(DISTINCT i2.indicator ORDER BY i2.indicator))[1:5] AS shared_iocs
			FROM target_iocs ti
			JOIN public.indicators i2
			  ON i2.indicator = ti.indicator
			 AND i2.removed_at IS NULL
			 AND i2.pulse_id <> $1
			GROUP BY i2.pulse_id
		),
		candidate_ids AS (
			SELECT pulse_id FROM ioc_overlap
			UNION
			SELECT p.id
			FROM public.pulses p
			WHERE p.id <> $1
			  AND EXISTS (
				SELECT 1 FROM unnest(p.malware_families) AS pm
				JOIN target_malware tm ON LOWER(TRIM(pm)) = tm.val
			  )
			UNION
			SELECT p.id
			FROM public.pulses p
			WHERE p.id <> $1
			  AND EXISTS (
				SELECT 1 FROM unnest(p.attack_ids) AS pa
				JOIN target_attack ta ON UPPER(TRIM(pa)) = ta.val
			  )
			UNION
			SELECT i.pulse_id
			FROM public.indicators i
			JOIN target_cves tc ON UPPER(TRIM(i.indicator)) = tc.val
			WHERE i.pulse_id <> $1 AND i.removed_at IS NULL
			UNION
			SELECT p.id
			FROM public.pulses p
			WHERE p.id <> $1
			  AND EXISTS (
				SELECT 1 FROM unnest(p.tags) AS pt
				JOIN target_cves tc ON UPPER(TRIM(pt)) = tc.val
			  )
		),
		scored AS (
			SELECT
				p.id,
				COALESCE(p.name, '') AS name,
				COALESCE(p.description, '') AS description,
				COALESCE(p.author_name, '') AS author_name,
				COALESCE(p.tlp, '') AS tlp,
				p.created,
				p.modified,
				p.collected_at,
				(SELECT COUNT(*)::int FROM public.indicators i WHERE i.pulse_id = p.id AND i.removed_at IS NULL) AS indicator_count,
				p.tags,
				p.targeted_countries,
				p.industries,
				p.malware_families,
				p.attack_ids,
				COALESCE(p.adversary, '') AS adversary,
				COALESCE(io.shared_ioc_count, 0) AS shared_ioc_count,
				COALESCE(io.shared_iocs, '{}'::text[]) AS shared_iocs,
				COALESCE((
					SELECT ARRAY_AGG(DISTINCT LOWER(TRIM(pm)) ORDER BY LOWER(TRIM(pm)))
					FROM unnest(p.malware_families) AS pm
					JOIN target_malware tm ON LOWER(TRIM(pm)) = tm.val
				), '{}'::text[]) AS shared_malware,
				COALESCE((
					SELECT ARRAY_AGG(DISTINCT cve_val ORDER BY cve_val)
					FROM (
						SELECT UPPER(TRIM(ci.indicator)) AS cve_val
						FROM public.indicators ci
						JOIN target_cves tc ON UPPER(TRIM(ci.indicator)) = tc.val
						WHERE ci.pulse_id = p.id AND ci.removed_at IS NULL
						UNION
						SELECT UPPER(TRIM(ct)) AS cve_val
						FROM unnest(p.tags) AS ct
						JOIN target_cves tc ON UPPER(TRIM(ct)) = tc.val
					) c_all
				), '{}'::text[]) AS shared_cves,
				COALESCE((
					SELECT ARRAY_AGG(DISTINCT UPPER(TRIM(pa)) ORDER BY UPPER(TRIM(pa)))
					FROM unnest(p.attack_ids) AS pa
					JOIN target_attack ta ON UPPER(TRIM(pa)) = ta.val
				), '{}'::text[]) AS shared_attack_ids
			FROM candidate_ids c
			JOIN public.pulses p ON p.id = c.pulse_id
			LEFT JOIN ioc_overlap io ON io.pulse_id = p.id
			WHERE p.id <> $1
		)
		SELECT
			id, name, description, author_name, tlp, created, modified, collected_at, indicator_count,
			tags, targeted_countries, industries, malware_families, attack_ids, adversary,
			shared_ioc_count, shared_iocs, shared_malware, shared_cves, shared_attack_ids,
			(
				shared_ioc_count * 4
				+ COALESCE(array_length(shared_cves, 1), 0) * 4
				+ COALESCE(array_length(shared_malware, 1), 0) * 3
				+ COALESCE(array_length(shared_attack_ids, 1), 0) * 2
			)::int AS overlap_score
		FROM scored
		WHERE shared_ioc_count > 0
		   OR COALESCE(array_length(shared_malware, 1), 0) > 0
		   OR COALESCE(array_length(shared_cves, 1), 0) > 0
		   OR COALESCE(array_length(shared_attack_ids, 1), 0) > 0
		ORDER BY overlap_score DESC, modified DESC NULLS LAST, id DESC
		LIMIT $2
		`,
		pulseID,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("find related pulses for %s: %w", pulseID, err)
	}
	defer rows.Close()

	matches := make([]models.RelatedPulseMatch, 0)
	for rows.Next() {
		var m models.RelatedPulseMatch
		if err := rows.Scan(
			&m.Pulse.ID,
			&m.Pulse.Name,
			&m.Pulse.Description,
			&m.Pulse.AuthorName,
			&m.Pulse.TLP,
			&m.Pulse.Created,
			&m.Pulse.Modified,
			&m.Pulse.CollectedAt,
			&m.Pulse.IndicatorCount,
			&m.Pulse.Tags,
			&m.Pulse.TargetedCountries,
			&m.Pulse.Industries,
			&m.Pulse.MalwareFamilies,
			&m.Pulse.AttackIDs,
			&m.Pulse.Adversary,
			&m.SharedIOCCount,
			&m.SharedIOCs,
			&m.SharedMalware,
			&m.SharedCVEs,
			&m.SharedAttackIDs,
			&m.Score,
		); err != nil {
			return nil, fmt.Errorf("scan related pulse row: %w", err)
		}
		ensurePulseRecordSlices(&m.Pulse)
		ensureRelatedSlices(&m)
		m.Reasons = buildRelatedReasons(m)
		matches = append(matches, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate related pulse rows: %w", err)
	}

	return matches, nil
}

func ensureRelatedSlices(m *models.RelatedPulseMatch) {
	if m.SharedIOCs == nil {
		m.SharedIOCs = []string{}
	}
	if m.SharedMalware == nil {
		m.SharedMalware = []string{}
	}
	if m.SharedCVEs == nil {
		m.SharedCVEs = []string{}
	}
	if m.SharedAttackIDs == nil {
		m.SharedAttackIDs = []string{}
	}
}

func buildRelatedReasons(m models.RelatedPulseMatch) []string {
	reasons := make([]string, 0, 4)
	if m.SharedIOCCount > 0 {
		sample := strings.Join(m.SharedIOCs, ", ")
		if m.SharedIOCCount > len(m.SharedIOCs) && sample != "" {
			reasons = append(reasons, fmt.Sprintf("%d shared active IOCs (e.g. %s)", m.SharedIOCCount, sample))
		} else if sample != "" {
			reasons = append(reasons, fmt.Sprintf("%d shared active IOC(s): %s", m.SharedIOCCount, sample))
		}
	}
	if len(m.SharedMalware) > 0 {
		reasons = append(reasons, fmt.Sprintf("Shared malware: %s", strings.Join(summarizeSlice(m.SharedMalware, 4), ", ")))
	}
	if len(m.SharedCVEs) > 0 {
		reasons = append(reasons, fmt.Sprintf("Shared CVE(s): %s", strings.Join(summarizeSlice(m.SharedCVEs, 4), ", ")))
	}
	if len(m.SharedAttackIDs) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d shared ATT&CK technique(s): %s", len(m.SharedAttackIDs), strings.Join(summarizeSlice(m.SharedAttackIDs, 4), ", ")))
	}
	return reasons
}

func summarizeSlice(items []string, limit int) []string {
	if len(items) <= limit {
		return items
	}
	out := append([]string(nil), items[:limit]...)
	out = append(out, fmt.Sprintf("+%d more", len(items)-limit))
	return out
}

func escapeLikePattern(raw string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return replacer.Replace(raw)
}

func ensurePulseRecordSlices(rec *models.PulseRecord) {
	if rec.Tags == nil {
		rec.Tags = []string{}
	}
	if rec.TargetedCountries == nil {
		rec.TargetedCountries = []string{}
	}
	if rec.Industries == nil {
		rec.Industries = []string{}
	}
	if rec.MalwareFamilies == nil {
		rec.MalwareFamilies = []string{}
	}
	if rec.AttackIDs == nil {
		rec.AttackIDs = []string{}
	}
}

// GetIndicatorSummary returns aggregate first/last seen timestamps, pulse reach, and observed types
// across all non-deleted occurrences of value without fabricating unavailable timestamps.
func (r *PostgresPulseQueryRepository) GetIndicatorSummary(ctx context.Context, value string) (models.IndicatorLookupSummary, error) {
	summary := models.IndicatorLookupSummary{
		TimestampSource: "unavailable",
		ObservedTypes:   []string{},
	}
	if r == nil || r.db == nil {
		return summary, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		minInd  *time.Time
		maxInd  *time.Time
		minAny  *time.Time
		maxAny  *time.Time
		pulses  int
		obsType []string
	)
	err := r.db.QueryRow(
		ctx,
		`
		SELECT
			MIN(i.created),
			MAX(i.created),
			MIN(COALESCE(i.created, p.modified, p.created)),
			MAX(COALESCE(i.created, p.modified, p.created)),
			COUNT(DISTINCT i.pulse_id)::int,
			COALESCE(ARRAY_AGG(DISTINCT NULLIF(TRIM(i.type), '')) FILTER (WHERE NULLIF(TRIM(i.type), '') IS NOT NULL), '{}'::text[])
		FROM public.indicators i
		JOIN public.pulses p ON p.id = i.pulse_id
		WHERE i.indicator = $1 AND i.removed_at IS NULL
		`,
		value,
	).Scan(&minInd, &maxInd, &minAny, &maxAny, &pulses, &obsType)
	if err != nil {
		return summary, fmt.Errorf("summarize indicator lookup: %w", err)
	}

	summary.DistinctPulses = pulses
	if obsType != nil {
		sort.Strings(obsType)
		summary.ObservedTypes = obsType
	}
	switch {
	case minInd != nil:
		summary.FirstSeen = minInd
		if maxInd != nil {
			summary.LastSeen = maxInd
		} else {
			summary.LastSeen = minInd
		}
		summary.TimestampSource = "indicator"
	case minAny != nil:
		summary.FirstSeen = minAny
		if maxAny != nil {
			summary.LastSeen = maxAny
		} else {
			summary.LastSeen = minAny
		}
		summary.TimestampSource = "pulse_fallback"
	default:
		summary.TimestampSource = "unavailable"
	}
	return summary, nil
}

// GetPulseTimeline builds a chronological timeline from recorded pulse and active indicator timestamps
// without fabricating events when timestamps are missing.
func (r *PostgresPulseQueryRepository) GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error) {
	out := models.PulseTimelineResponse{
		PulseID:           pulseID,
		MissingTimestamps: []string{},
		Events:            []models.PulseTimelineEvent{},
	}
	if r == nil || r.db == nil {
		return out, errors.New("query repository database pool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var pulseName string
	err := r.db.QueryRow(
		ctx,
		`SELECT COALESCE(name, ''), created, modified, collected_at FROM public.pulses WHERE id = $1`,
		pulseID,
	).Scan(&pulseName, &out.PulseCreated, &out.PulseModified, &out.PulseCollected)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, ErrNotFound
		}
		return out, fmt.Errorf("get pulse timeline header %s: %w", pulseID, err)
	}

	if err := r.db.QueryRow(
		ctx,
		`
		SELECT
			COUNT(*)::int,
			COUNT(created)::int,
			MIN(created),
			MAX(created)
		FROM public.indicators
		WHERE pulse_id = $1 AND removed_at IS NULL
		`,
		pulseID,
	).Scan(
		&out.TotalActiveIndicators,
		&out.IndicatorsWithTimestamp,
		&out.FirstIndicatorAt,
		&out.LastIndicatorAt,
	); err != nil {
		return out, fmt.Errorf("aggregate indicator timestamps for %s: %w", pulseID, err)
	}
	out.IndicatorsMissingTimestamp = out.TotalActiveIndicators - out.IndicatorsWithTimestamp

	if out.PulseCreated == nil {
		out.MissingTimestamps = append(out.MissingTimestamps, "Pulse created timestamp not recorded")
	}
	if out.PulseModified == nil {
		out.MissingTimestamps = append(out.MissingTimestamps, "Pulse modified timestamp not recorded")
	}
	if out.PulseCollected == nil {
		out.MissingTimestamps = append(out.MissingTimestamps, "Pulse collected timestamp not recorded")
	}
	if out.IndicatorsMissingTimestamp > 0 {
		out.MissingTimestamps = append(out.MissingTimestamps, fmt.Sprintf("%d active indicator(s) missing timestamp", out.IndicatorsMissingTimestamp))
	}

	events := make([]models.PulseTimelineEvent, 0, 8)
	if out.PulseCreated != nil {
		ts := out.PulseCreated.UTC()
		events = append(events, models.PulseTimelineEvent{
			Timestamp:      &ts,
			TimestampLabel: ts.Format(time.RFC3339),
			Precision:      "exact",
			Source:         "pulse",
			Title:          "Pulse created",
			Detail:         fmt.Sprintf("Initial pulse publication metadata (%s)", fallbackPulseLabel(pulseName, pulseID)),
		})
	}

	rows, err := r.db.Query(
		ctx,
		`
		SELECT
			MIN(created) AS first_in_day,
			to_char(created AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day_utc,
			COUNT(*)::int AS cnt
		FROM public.indicators
		WHERE pulse_id = $1 AND removed_at IS NULL AND created IS NOT NULL
		GROUP BY day_utc
		ORDER BY day_utc ASC
		`,
		pulseID,
	)
	if err != nil {
		return out, fmt.Errorf("query indicator timeline buckets for %s: %w", pulseID, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			firstInDay time.Time
			dayUTC     string
			cnt        int
		)
		if err := rows.Scan(&firstInDay, &dayUTC, &cnt); err != nil {
			return out, fmt.Errorf("scan indicator timeline bucket: %w", err)
		}
		ts := firstInDay.UTC()
		noun := "indicators"
		if cnt == 1 {
			noun = "indicator"
		}
		events = append(events, models.PulseTimelineEvent{
			Timestamp:      &ts,
			TimestampLabel: dayUTC,
			Precision:      "day_bucket",
			Source:         "indicator",
			Title:          fmt.Sprintf("%d active %s observed", cnt, noun),
			Detail:         fmt.Sprintf("Grouped active indicators with creation date on %s (UTC)", dayUTC),
			Count:          cnt,
		})
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("iterate indicator timeline buckets: %w", err)
	}

	if out.PulseModified != nil {
		ts := out.PulseModified.UTC()
		events = append(events, models.PulseTimelineEvent{
			Timestamp:      &ts,
			TimestampLabel: ts.Format(time.RFC3339),
			Precision:      "exact",
			Source:         "pulse",
			Title:          "Pulse modified",
			Detail:         "Latest upstream pulse modification timestamp recorded",
		})
	}
	if out.PulseCollected != nil {
		ts := out.PulseCollected.UTC()
		events = append(events, models.PulseTimelineEvent{
			Timestamp:      &ts,
			TimestampLabel: ts.Format(time.RFC3339),
			Precision:      "exact",
			Source:         "collector",
			Title:          "Pulse collected",
			Detail:         "Retrieved and stored by ThreatScope collector",
		})
	}

	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp == nil || events[j].Timestamp == nil {
			return false
		}
		if events[i].Timestamp.Equal(*events[j].Timestamp) {
			// Put pulse.created before indicator buckets and indicator buckets before pulse.modified when timestamps tie.
			return timelineOrderWeight(events[i]) < timelineOrderWeight(events[j])
		}
		return events[i].Timestamp.Before(*events[j].Timestamp)
	})
	out.Events = events
	return out, nil
}

func timelineOrderWeight(ev models.PulseTimelineEvent) int {
	if ev.Source == "pulse" && ev.Title == "Pulse created" {
		return 0
	}
	if ev.Source == "indicator" {
		return 1
	}
	if ev.Source == "collector" {
		return 3
	}
	return 2
}

func fallbackPulseLabel(name, id string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return id
}
