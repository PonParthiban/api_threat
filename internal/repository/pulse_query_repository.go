package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"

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

	return models.PulseFilterOptions{
		Tags:           tags,
		Countries:      countries,
		Industries:     industries,
		IndicatorTypes: indTypes,
	}, nil
}

func (r *PostgresPulseQueryRepository) queryArrayFilterOptions(ctx context.Context, column string) ([]models.FilterOption, error) {
	// Whitelist allowed column names so query construction never interpolates user input.
	switch column {
	case "tags", "targeted_countries", "industries":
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

	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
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
