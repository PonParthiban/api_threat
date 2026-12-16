package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"alienvault-collector/internal/models"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

const (
	defaultDialTimeout     = 5 * time.Second
	defaultConnMaxLifetime = 10 * time.Minute
	maxOpenConns           = 5
	maxIdleConns           = 2
	// BackfillJobPulses identifies the single resumable initial-backfill cursor in analytics_sync_state.
	BackfillJobPulses = "pulses_initial_backfill"
)

// AnalyticsWriter writes deduplicated batches and tracks one-time backfill progress in ClickHouse.
type AnalyticsWriter interface {
	EnsureSchema(ctx context.Context) error
	InsertPulsesBatch(ctx context.Context, rows []models.PulseAnalyticsRow) error
	InsertIndicatorsBatch(ctx context.Context, rows []models.IndicatorAnalyticsRow) error
	GetBackfillState(ctx context.Context, jobName string) (models.AnalyticsBackfillState, error)
	SaveBackfillState(ctx context.Context, state models.AnalyticsBackfillState) error
}

// AnalyticsReader serves aggregated analytics queries from ClickHouse.
type AnalyticsReader interface {
	Ping(ctx context.Context) error
	PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error)
	IndicatorTypes(ctx context.Context, limit int) ([]models.CategoryCount, error)
	TopMalwareFamilies(ctx context.Context, limit int) ([]models.CategoryCount, error)
	TopCountries(ctx context.Context, limit int) ([]models.CategoryCount, error)
	TopIndustries(ctx context.Context, limit int) ([]models.CategoryCount, error)
}

// Store implements both AnalyticsWriter and AnalyticsReader backed by native ClickHouse TCP.
type Store struct {
	conn driver.Conn

	stateMu     sync.Mutex
	lastStateV  uint64
}

var (
	_ AnalyticsWriter = (*Store)(nil)
	_ AnalyticsReader = (*Store)(nil)
)

// Connect parses clickhouseURL (without logging or wrapping credentials), opens a connection pool,
// and verifies ClickHouse connectivity via Ping.
func Connect(ctx context.Context, clickhouseURL string) (*Store, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	opts, err := ch.ParseDSN(clickhouseURL)
	if err != nil {
		// Never include the DSN or credentials in error messages.
		return nil, errors.New("invalid ClickHouse connection URL")
	}
	opts.DialTimeout = defaultDialTimeout
	opts.ConnMaxLifetime = defaultConnMaxLifetime
	opts.MaxOpenConns = maxOpenConns
	opts.MaxIdleConns = maxIdleConns

	conn, err := ch.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open ClickHouse connection: %w", err)
	}

	if err := conn.Ping(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping ClickHouse: %w", err)
	}

	return &Store{conn: conn}, nil
}

// Close releases the underlying ClickHouse connection pool.
func (s *Store) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close()
}

// Ping verifies ClickHouse reachability within ctx.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.conn == nil {
		return errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.conn.Ping(ctx)
}

// SchemaStatements returns the ordered ClickHouse DDL statements required by Stage 7.
func SchemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS analytics_pulses (
			pulse_id String,
			name String,
			tlp String,
			activity_at DateTime64(3, 'UTC'),
			created_at Nullable(DateTime64(3, 'UTC')),
			modified_at Nullable(DateTime64(3, 'UTC')),
			tags Array(String),
			targeted_countries Array(String),
			industries Array(String),
			malware_families Array(String),
			attack_ids Array(String),
			adversary String,
			indicator_count UInt32,
			version UInt64,
			synced_at DateTime64(3, 'UTC')
		)
		ENGINE = ReplacingMergeTree(version)
		ORDER BY (pulse_id)`,
		`CREATE TABLE IF NOT EXISTS pulse_indicators (
			pulse_id String,
			indicator_id Int64,
			indicator String,
			type String,
			is_deleted UInt8,
			created_at Nullable(DateTime64(3, 'UTC')),
			version UInt64,
			synced_at DateTime64(3, 'UTC')
		)
		ENGINE = ReplacingMergeTree(version)
		ORDER BY (pulse_id, indicator_id)`,
		`CREATE TABLE IF NOT EXISTS analytics_sync_state (
			job_name String,
			last_pulse_id String,
			completed UInt8,
			version UInt64,
			updated_at DateTime64(6, 'UTC')
		)
		ENGINE = ReplacingMergeTree(version)
		ORDER BY (job_name)`,
	}
}

// EnsureSchema creates the Stage 7 ClickHouse tables idempotently in the configured database.
func (s *Store) EnsureSchema(ctx context.Context) error {
	if s == nil || s.conn == nil {
		return errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for _, stmt := range SchemaStatements() {
		if err := s.conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("ensure ClickHouse analytics schema: %w", err)
		}
	}
	return nil
}

// InsertPulsesBatch inserts a columnar batch into analytics_pulses.
func (s *Store) InsertPulsesBatch(ctx context.Context, rows []models.PulseAnalyticsRow) error {
	if s == nil || s.conn == nil {
		return errors.New("ClickHouse store is not initialized")
	}
	if len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO analytics_pulses (
		pulse_id, name, tlp, activity_at, created_at, modified_at,
		tags, targeted_countries, industries, malware_families, attack_ids,
		adversary, indicator_count, version, synced_at
	)`)
	if err != nil {
		return fmt.Errorf("prepare analytics_pulses batch: %w", err)
	}

	for _, r := range rows {
		if err := batch.Append(
			r.PulseID,
			r.Name,
			r.TLP,
			r.ActivityAt.UTC(),
			utcPtr(r.CreatedAt),
			utcPtr(r.ModifiedAt),
			nonNilStrings(r.Tags),
			nonNilStrings(r.TargetedCountries),
			nonNilStrings(r.Industries),
			nonNilStrings(r.MalwareFamilies),
			nonNilStrings(r.AttackIDs),
			r.Adversary,
			r.IndicatorCount,
			r.Version,
			r.SyncedAt.UTC(),
		); err != nil {
			return fmt.Errorf("append analytics_pulses row %s: %w", r.PulseID, err)
		}
	}

	if err := batch.Send(); err != nil {
		return fmt.Errorf("send analytics_pulses batch (%d rows): %w", len(rows), err)
	}
	return nil
}

// InsertIndicatorsBatch inserts a columnar batch (active indicators + soft-delete tombstones) into pulse_indicators.
func (s *Store) InsertIndicatorsBatch(ctx context.Context, rows []models.IndicatorAnalyticsRow) error {
	if s == nil || s.conn == nil {
		return errors.New("ClickHouse store is not initialized")
	}
	if len(rows) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO pulse_indicators (
		pulse_id, indicator_id, indicator, type, is_deleted, created_at, version, synced_at
	)`)
	if err != nil {
		return fmt.Errorf("prepare pulse_indicators batch: %w", err)
	}

	for _, r := range rows {
		if err := batch.Append(
			r.PulseID,
			r.IndicatorID,
			r.Indicator,
			r.Type,
			r.IsDeleted,
			utcPtr(r.CreatedAt),
			r.Version,
			r.SyncedAt.UTC(),
		); err != nil {
			return fmt.Errorf("append pulse_indicators row %s/%d: %w", r.PulseID, r.IndicatorID, err)
		}
	}

	if err := batch.Send(); err != nil {
		return fmt.Errorf("send pulse_indicators batch (%d rows): %w", len(rows), err)
	}
	return nil
}

// GetBackfillState returns the latest saved checkpoint for jobName, or zero state if never started.
func (s *Store) GetBackfillState(ctx context.Context, jobName string) (models.AnalyticsBackfillState, error) {
	if s == nil || s.conn == nil {
		return models.AnalyticsBackfillState{}, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rows, err := s.conn.Query(
		ctx,
		`SELECT
			argMax(last_pulse_id, version) AS last_pulse_id,
			argMax(completed, version) AS completed,
			argMax(updated_at, version) AS updated_at,
			max(version) AS max_ver
		FROM analytics_sync_state
		WHERE job_name = @job
		GROUP BY job_name`,
		ch.Named("job", jobName),
	)
	if err != nil {
		return models.AnalyticsBackfillState{}, fmt.Errorf("query ClickHouse sync state: %w", err)
	}
	defer rows.Close()

	state := models.AnalyticsBackfillState{JobName: jobName}
	if rows.Next() {
		var (
			completedU8 uint8
			maxVer      uint64
		)
		if err := rows.Scan(&state.LastPulseID, &completedU8, &state.UpdatedAt, &maxVer); err != nil {
			return models.AnalyticsBackfillState{}, fmt.Errorf("scan ClickHouse sync state: %w", err)
		}
		state.Completed = completedU8 == 1

		s.stateMu.Lock()
		if maxVer > s.lastStateV {
			s.lastStateV = maxVer
		}
		s.stateMu.Unlock()
	}
	if err := rows.Err(); err != nil {
		return models.AnalyticsBackfillState{}, fmt.Errorf("iterate ClickHouse sync state: %w", err)
	}

	return state, nil
}

// SaveBackfillState persists an updated backfill cursor or completion flag monotonically.
func (s *Store) SaveBackfillState(ctx context.Context, state models.AnalyticsBackfillState) error {
	if s == nil || s.conn == nil {
		return errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := time.Now().UTC()
	s.stateMu.Lock()
	ver := uint64(now.UnixMicro())
	if ver <= s.lastStateV {
		ver = s.lastStateV + 1
	}
	s.lastStateV = ver
	s.stateMu.Unlock()

	var completed uint8
	if state.Completed {
		completed = 1
	}

	batch, err := s.conn.PrepareBatch(ctx, `INSERT INTO analytics_sync_state (
		job_name, last_pulse_id, completed, version, updated_at
	)`)
	if err != nil {
		return fmt.Errorf("prepare analytics_sync_state batch: %w", err)
	}
	if err := batch.Append(state.JobName, state.LastPulseID, completed, ver, now); err != nil {
		return fmt.Errorf("append analytics_sync_state row: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send analytics_sync_state row: %w", err)
	}
	return nil
}

// PulsesOverTime returns daily pulse counts over the trailing N days, deduplicated by pulse_id.
func (s *Store) PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if days <= 0 {
		days = 30
	}

	rows, err := s.conn.Query(
		ctx,
		`SELECT
			formatDateTime(toStartOfDay(activity_at), '%Y-%m-%d', 'UTC') AS bucket_date,
			toInt64(count()) AS pulse_count
		FROM (
			SELECT
				pulse_id,
				argMax(activity_at, version) AS activity_at
			FROM analytics_pulses
			GROUP BY pulse_id
		)
		WHERE activity_at >= now64(3, 'UTC') - toIntervalDay(@days)
		GROUP BY bucket_date
		ORDER BY bucket_date ASC`,
		ch.Named("days", days),
	)
	if err != nil {
		return nil, fmt.Errorf("query pulses over time: %w", err)
	}
	defer rows.Close()

	points := make([]models.TimelinePoint, 0)
	for rows.Next() {
		var p models.TimelinePoint
		if err := rows.Scan(&p.Date, &p.Count); err != nil {
			return nil, fmt.Errorf("scan pulses over time row: %w", err)
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pulses over time rows: %w", err)
	}
	return points, nil
}

// IndicatorTypes returns counts of active (non-soft-deleted), deduplicated indicators grouped by type.
func (s *Store) IndicatorTypes(ctx context.Context, limit int) ([]models.CategoryCount, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("ClickHouse store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 20
	}

	rows, err := s.conn.Query(
		ctx,
		`SELECT
			type,
			toInt64(count()) AS cnt
		FROM (
			SELECT
				pulse_id,
				indicator_id,
				argMax(type, version) AS type,
				argMax(is_deleted, version) AS is_deleted
			FROM pulse_indicators
			GROUP BY pulse_id, indicator_id
		)
		WHERE is_deleted = 0 AND trimBoth(type) != ''
		GROUP BY type
		ORDER BY cnt DESC, type ASC
		LIMIT @limit`,
		ch.Named("limit", limit),
	)
	if err != nil {
		return nil, fmt.Errorf("query indicator types: %w", err)
	}
	defer rows.Close()

	return scanCategoryCounts(rows, "indicator types")
}

// TopMalwareFamilies returns top malware families ranked by deduplicated pulse count.
func (s *Store) TopMalwareFamilies(ctx context.Context, limit int) ([]models.CategoryCount, error) {
	return s.topArrayCategory(ctx, "malware_families", limit)
}

// TopCountries returns top targeted countries (case-normalized) ranked by deduplicated pulse count.
func (s *Store) TopCountries(ctx context.Context, limit int) ([]models.CategoryCount, error) {
	return s.topArrayCategory(ctx, "targeted_countries", limit)
}

// TopIndustries returns top targeted industries (case-normalized) ranked by deduplicated pulse count.
func (s *Store) TopIndustries(ctx context.Context, limit int) ([]models.CategoryCount, error) {
	return s.topArrayCategory(ctx, "industries", limit)
}

var allowedArrayColumns = map[string]struct{}{
	"malware_families":   {},
	"targeted_countries": {},
	"industries":         {},
}

func (s *Store) topArrayCategory(ctx context.Context, col string, limit int) ([]models.CategoryCount, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("ClickHouse store is not initialized")
	}
	if _, ok := allowedArrayColumns[col]; !ok {
		return nil, fmt.Errorf("unsupported analytics column %q", col)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 10
	}

	query := fmt.Sprintf(`SELECT
		min(label) AS name,
		toInt64(countDistinct(pulse_id)) AS cnt
	FROM (
		SELECT
			pulse_id,
			trimBoth(item) AS label,
			lowerUTF8(trimBoth(item)) AS key
		FROM (
			SELECT
				pulse_id,
				argMax(%s, version) AS items
			FROM analytics_pulses
			GROUP BY pulse_id
		)
		ARRAY JOIN items AS item
		WHERE trimBoth(item) != ''
	)
	GROUP BY key
	ORDER BY cnt DESC, name ASC
	LIMIT @limit`, col)

	rows, err := s.conn.Query(ctx, query, ch.Named("limit", limit))
	if err != nil {
		return nil, fmt.Errorf("query top %s: %w", col, err)
	}
	defer rows.Close()

	return scanCategoryCounts(rows, col)
}

func scanCategoryCounts(rows driver.Rows, label string) ([]models.CategoryCount, error) {
	out := make([]models.CategoryCount, 0)
	for rows.Next() {
		var item models.CategoryCount
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, fmt.Errorf("scan %s row: %w", label, err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s rows: %w", label, err)
	}
	return out, nil
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func nonNilStrings(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}
