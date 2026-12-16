package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5/pgxpool"
)

func openTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	testDBURL := os.Getenv("TEST_DATABASE_URL")
	if testDBURL == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration test")
	}

	if mainDBURL := os.Getenv("DATABASE_URL"); mainDBURL != "" && mainDBURL == testDBURL {
		t.Fatalf("TEST_DATABASE_URL must not match DATABASE_URL")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, testDBURL)
	if err != nil {
		t.Fatalf("failed to create test pgxpool: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("failed to ping test PostgreSQL database: %v", err)
	}

	var currentDB string
	if err := pool.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDB); err != nil {
		t.Fatalf("failed to verify test database name: %v", err)
	}
	if !strings.HasSuffix(currentDB, "_test") {
		t.Fatalf("refusing to run integration tests against non-test database %q (must end with _test)", currentDB)
	}

	ensureTestSchema(t, ctx, pool)
	return pool
}

func ensureTestSchema(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()

	var pulsesReg, indicatorsReg, cpReg, outboxReg *string
	err := pool.QueryRow(
		ctx,
		`SELECT to_regclass('public.pulses')::text, to_regclass('public.indicators')::text, to_regclass('public.collector_checkpoints')::text, to_regclass('public.outbox_events')::text`,
	).Scan(&pulsesReg, &indicatorsReg, &cpReg, &outboxReg)
	if err != nil {
		t.Fatalf("failed to inspect test schema: %v", err)
	}
	if pulsesReg != nil && indicatorsReg != nil && cpReg != nil && outboxReg != nil {
		return
	}

	schemaSQL := `
		CREATE TABLE IF NOT EXISTS public.pulses (
			id text NOT NULL,
			name text,
			description text,
			author_name text,
			tlp text,
			created timestamp with time zone,
			modified timestamp with time zone,
			indicators_hash text,
			tags text[] NOT NULL DEFAULT '{}',
			targeted_countries text[] NOT NULL DEFAULT '{}',
			industries text[] NOT NULL DEFAULT '{}',
			malware_families text[] NOT NULL DEFAULT '{}',
			attack_ids text[] NOT NULL DEFAULT '{}',
			adversary text NOT NULL DEFAULT '',
			metadata_hash text,
			CONSTRAINT pulses_pkey PRIMARY KEY (id)
		);

		CREATE TABLE IF NOT EXISTS public.indicators (
			id bigint NOT NULL,
			pulse_id text NOT NULL,
			indicator text NOT NULL,
			type text,
			is_active boolean,
			created timestamp with time zone,
			removed_at timestamp with time zone,
			CONSTRAINT indicators_pkey PRIMARY KEY (pulse_id, id),
			CONSTRAINT indicators_pulse_id_fkey FOREIGN KEY (pulse_id) REFERENCES public.pulses(id) ON DELETE CASCADE
		);

		CREATE TABLE IF NOT EXISTS public.collector_checkpoints (
			source text NOT NULL,
			last_modified_since timestamp with time zone NOT NULL,
			soft_delete_enabled boolean NOT NULL DEFAULT false,
			metadata_backfilled boolean NOT NULL DEFAULT false,
			updated_at timestamp with time zone NOT NULL DEFAULT NOW(),
			CONSTRAINT collector_checkpoints_pkey PRIMARY KEY (source)
		);

		CREATE TABLE IF NOT EXISTS public.outbox_events (
			id bigserial PRIMARY KEY,
			event_id text NOT NULL UNIQUE,
			pulse_id text NOT NULL REFERENCES public.pulses(id) ON DELETE CASCADE,
			event_type text NOT NULL,
			payload jsonb NOT NULL,
			created_at timestamp with time zone NOT NULL DEFAULT NOW(),
			sent_at timestamp with time zone,
			attempts integer NOT NULL DEFAULT 0,
			last_error text,
			next_attempt_at timestamp with time zone NOT NULL DEFAULT NOW()
		);
	`

	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		t.Fatalf("failed to ensure test schema: %v", err)
	}
}

func cleanupTestPulse(t *testing.T, pool *pgxpool.Pool, pulseID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, _ = pool.Exec(ctx, `DELETE FROM public.indicators WHERE pulse_id = $1`, pulseID)
		_, _ = pool.Exec(ctx, `DELETE FROM public.pulses WHERE id = $1`, pulseID)
	})
}

func TestIntegration_SavePulseWithIndicators_Commits(t *testing.T) {
	pool := openTestPool(t)
	repo := NewPulseRepository(pool)

	pulse := samplePulse()
	pulse.ID = fmt.Sprintf("test-pulse-commit-%d", time.Now().UnixNano())
	cleanupTestPulse(t, pool, pulse.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := repo.SavePulseWithIndicators(ctx, pulse); err != nil {
		t.Fatalf("SavePulseWithIndicators failed: %v", err)
	}

	var gotID, gotName, gotDesc, gotAuthor, gotTLP string
	err := pool.QueryRow(
		ctx,
		`SELECT id, name, description, author_name, tlp FROM public.pulses WHERE id = $1`,
		pulse.ID,
	).Scan(&gotID, &gotName, &gotDesc, &gotAuthor, &gotTLP)
	if err != nil {
		t.Fatalf("failed to query committed pulse: %v", err)
	}
	if gotID != pulse.ID || gotName != pulse.Name || gotDesc != pulse.Description || gotAuthor != pulse.AuthorName || gotTLP != pulse.TLP {
		t.Fatalf("committed pulse mismatch: got (%q, %q, %q, %q, %q)", gotID, gotName, gotDesc, gotAuthor, gotTLP)
	}

	var indicatorCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1`, pulse.ID).Scan(&indicatorCount); err != nil {
		t.Fatalf("failed to count committed indicators: %v", err)
	}
	if indicatorCount != len(pulse.Indicators) {
		t.Fatalf("expected %d indicator rows, got %d", len(pulse.Indicators), indicatorCount)
	}

	var active101, active102 bool
	if err := pool.QueryRow(ctx, `SELECT is_active FROM public.indicators WHERE pulse_id = $1 AND id = 101`, pulse.ID).Scan(&active101); err != nil {
		t.Fatalf("failed to query indicator 101: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT is_active FROM public.indicators WHERE pulse_id = $1 AND id = 102`, pulse.ID).Scan(&active102); err != nil {
		t.Fatalf("failed to query indicator 102: %v", err)
	}
	if !active101 || active102 {
		t.Fatalf("unexpected is_active values: 101=%v, 102=%v", active101, active102)
	}
}

func TestIntegration_SavePulseWithIndicators_RollsBackOnIndicatorFailure(t *testing.T) {
	pool := openTestPool(t)
	repo := NewPulseRepository(pool)

	pulse := models.Pulse{
		ID:          fmt.Sprintf("test-pulse-rollback-%d", time.Now().UnixNano()),
		Name:        "Rollback Test Pulse",
		Description: "Should roll back completely on second indicator error",
		AuthorName:  "tester",
		TLP:         "green",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-02T00:00:00Z",
		Indicators: []models.Indicator{
			{
				ID:        201,
				Indicator: "198.51.100.1",
				Type:      "IPv4",
				IsActive:  1,
				Created:   "2026-01-01T00:00:00Z",
			},
			{
				ID:        202,
				Indicator: "trigger-fail",
				Type:      "domain",
				IsActive:  1,
				Created:   "2026-01-01T00:00:00Z",
			},
		},
	}
	cleanupTestPulse(t, pool, pulse.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Install a trigger that rejects only the second indicator for this test pulse,
	// forcing a real PostgreSQL error mid-transaction after pulse + first indicator insert.
	triggerSetupSQL := `
		CREATE OR REPLACE FUNCTION public.test_fail_indicator()
		RETURNS trigger AS $$
		BEGIN
			IF NEW.indicator = 'trigger-fail' THEN
				RAISE EXCEPTION 'simulated indicator insert failure for pulse %', NEW.pulse_id;
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;

		DROP TRIGGER IF EXISTS trg_test_fail_indicator ON public.indicators;
		CREATE TRIGGER trg_test_fail_indicator
			BEFORE INSERT ON public.indicators
			FOR EACH ROW
			EXECUTE FUNCTION public.test_fail_indicator();
	`
	if _, err := pool.Exec(ctx, triggerSetupSQL); err != nil {
		t.Fatalf("failed to create test failure trigger: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = pool.Exec(cleanCtx, `DROP TRIGGER IF EXISTS trg_test_fail_indicator ON public.indicators; DROP FUNCTION IF EXISTS public.test_fail_indicator();`)
	})

	err := repo.SavePulseWithIndicators(ctx, pulse)
	if err == nil {
		t.Fatal("expected SavePulseWithIndicators to fail on second indicator, got nil")
	}

	var pulseCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.pulses WHERE id = $1`, pulse.ID).Scan(&pulseCount); err != nil {
		t.Fatalf("failed to count pulses after rollback: %v", err)
	}
	if pulseCount != 0 {
		t.Fatalf("expected 0 pulse rows after rollback, got %d", pulseCount)
	}

	var indicatorCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1`, pulse.ID).Scan(&indicatorCount); err != nil {
		t.Fatalf("failed to count indicators after rollback: %v", err)
	}
	if indicatorCount != 0 {
		t.Fatalf("expected 0 indicator rows after rollback, got %d", indicatorCount)
	}

	var outboxCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.outbox_events WHERE pulse_id = $1`, pulse.ID).Scan(&outboxCount); err != nil {
		t.Fatalf("failed to count outbox events after rollback: %v", err)
	}
	if outboxCount != 0 {
		t.Fatalf("expected 0 outbox_events rows after rollback, got %d", outboxCount)
	}
}

func TestIntegration_SavePulseWithResult_DeduplicatesAndUpdates(t *testing.T) {
	pool := openTestPool(t)
	repo := NewPulseRepository(pool)

	pulseID := fmt.Sprintf("test-pulse-dedup-%d", time.Now().UnixNano())
	cleanupTestPulse(t, pool, pulseID)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Initial insert (modified = T2).
	initial := models.Pulse{
		ID:          pulseID,
		Name:        "Initial Pulse",
		Description: "v1",
		AuthorName:  "alice",
		TLP:         "white",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-02T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 301, Indicator: "192.0.2.10", Type: "IPv4", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
			{ID: 302, Indicator: "remove-me.invalid", Type: "domain", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
		},
	}
	res1, err := repo.SavePulseWithResult(ctx, initial)
	if err != nil {
		t.Fatalf("initial SavePulseWithResult failed: %v", err)
	}
	if res1.Outcome != PulseInserted || res1.IndicatorsProcessed != 2 {
		t.Fatalf("expected PulseInserted with 2 indicators, got %+v", res1)
	}

	// 2. Identical re-fetch is deduplicated (unchanged).
	res2, err := repo.SavePulseWithResult(ctx, initial)
	if err != nil {
		t.Fatalf("unchanged SavePulseWithResult failed: %v", err)
	}
	if res2.Outcome != PulseUnchanged {
		t.Fatalf("expected PulseUnchanged on identical re-fetch, got %+v", res2)
	}

	// 3. Stale pulse (modified = T1 < T2) must NOT overwrite newer data.
	stale := initial
	stale.Name = "Stale Overwrite Attempt"
	stale.Modified = "2026-01-01T12:00:00Z"
	stale.Indicators = []models.Indicator{
		{ID: 301, Indicator: "192.0.2.99", Type: "IPv4", IsActive: 0, Created: "2026-01-01T00:00:00Z"},
	}
	res3, err := repo.SavePulseWithResult(ctx, stale)
	if err != nil {
		t.Fatalf("stale SavePulseWithResult failed: %v", err)
	}
	if res3.Outcome != PulseUnchanged {
		t.Fatalf("expected PulseUnchanged for stale modified timestamp, got %+v", res3)
	}

	// 4. Newer pulse (modified = T3 > T2) with default SoftDeleteRemovedIndicators=false
	// updates pulse, updates indicator 301, deduplicates indicator 303, and leaves missing 302 untouched.
	updated := models.Pulse{
		ID:          pulseID,
		Name:        "Updated Pulse",
		Description: "v2",
		AuthorName:  "alice",
		TLP:         "amber",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-03T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 301, Indicator: "192.0.2.10", Type: "IPv4", IsActive: 0, Created: "2026-01-01T00:00:00Z"},
			{ID: 303, Indicator: "old-dup.invalid", Type: "domain", IsActive: 1, Created: "2026-01-03T00:00:00Z"},
			{ID: 303, Indicator: "final-303.invalid", Type: "domain", IsActive: 1, Created: "2026-01-03T00:00:00Z"},
		},
	}
	res4, err := repo.SavePulseWithResult(ctx, updated)
	if err != nil {
		t.Fatalf("updated SavePulseWithResult failed: %v", err)
	}
	if res4.Outcome != PulseUpdated || res4.IndicatorsProcessed != 2 || res4.IndicatorsPruned != 0 {
		t.Fatalf("expected PulseUpdated (2 processed, 0 pruned with flag off), got %+v", res4)
	}

	var totalCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1`, pulseID).Scan(&totalCount); err != nil {
		t.Fatalf("failed to count indicators: %v", err)
	}
	if totalCount != 3 {
		t.Fatalf("expected all 3 indicators preserved when soft delete is off, got %d", totalCount)
	}

	// 5. Turning SoftDeleteRemovedIndicators=true later re-processes the otherwise unchanged pulse
	// and soft-deletes missing indicator 302 via removed_at (never hard-deleting it).
	repo.SoftDeleteRemovedIndicators = true
	res5, err := repo.SavePulseWithResult(ctx, updated)
	if err != nil {
		t.Fatalf("soft-delete SavePulseWithResult failed: %v", err)
	}
	if res5.Outcome != PulseUpdated || res5.IndicatorsPruned != 1 {
		t.Fatalf("expected PulseUpdated with 1 soft-deleted indicator, got %+v", res5)
	}

	// Re-running with soft-delete still on and no changes is now PulseUnchanged.
	res6, err := repo.SavePulseWithResult(ctx, updated)
	if err != nil {
		t.Fatalf("repeat soft-delete SavePulseWithResult failed: %v", err)
	}
	if res6.Outcome != PulseUnchanged {
		t.Fatalf("expected PulseUnchanged on repeat run, got %+v", res6)
	}

	var gotName, gotTLP string
	if err := pool.QueryRow(ctx, `SELECT name, tlp FROM public.pulses WHERE id = $1`, pulseID).Scan(&gotName, &gotTLP); err != nil {
		t.Fatalf("failed to query updated pulse: %v", err)
	}
	if gotName != "Updated Pulse" || gotTLP != "amber" {
		t.Fatalf("unexpected updated pulse row: name=%q tlp=%q", gotName, gotTLP)
	}

	// Total rows remain 3 (soft-deleted row kept), active non-removed rows = 2.
	var activeCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1 AND removed_at IS NULL`, pulseID).Scan(&activeCount); err != nil {
		t.Fatalf("failed to count non-removed indicators: %v", err)
	}
	if activeCount != 2 {
		t.Fatalf("expected 2 non-removed indicators, got %d", activeCount)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM public.indicators WHERE pulse_id = $1`, pulseID).Scan(&totalCount); err != nil {
		t.Fatalf("failed to count total indicators: %v", err)
	}
	if totalCount != 3 {
		t.Fatalf("expected 3 total indicator rows (soft delete keeps history), got %d", totalCount)
	}

	var active302 bool
	var removed302 *time.Time
	if err := pool.QueryRow(ctx, `SELECT is_active, removed_at FROM public.indicators WHERE pulse_id = $1 AND id = 302`, pulseID).Scan(&active302, &removed302); err != nil {
		t.Fatalf("failed to query soft-deleted indicator 302: %v", err)
	}
	if active302 || removed302 == nil {
		t.Fatalf("expected indicator 302 soft-deleted (is_active=false, removed_at!=nil), got active=%v removed_at=%v", active302, removed302)
	}

	// 6. Re-adding previously soft-deleted indicator 302 clears removed_at = NULL.
	updated.Indicators = append(updated.Indicators, models.Indicator{
		ID: 302, Indicator: "remove-me.invalid", Type: "domain", IsActive: 1, Created: "2026-01-01T00:00:00Z",
	})
	res7, err := repo.SavePulseWithResult(ctx, updated)
	if err != nil {
		t.Fatalf("restore indicator SavePulseWithResult failed: %v", err)
	}
	if res7.Outcome != PulseUpdated {
		t.Fatalf("expected PulseUpdated when re-adding indicator, got %+v", res7)
	}
	if err := pool.QueryRow(ctx, `SELECT is_active, removed_at FROM public.indicators WHERE pulse_id = $1 AND id = 302`, pulseID).Scan(&active302, &removed302); err != nil {
		t.Fatalf("failed to query restored indicator 302: %v", err)
	}
	if !active302 || removed302 != nil {
		t.Fatalf("expected indicator 302 restored (is_active=true, removed_at=nil), got active=%v removed_at=%v", active302, removed302)
	}

	var active301 bool
	if err := pool.QueryRow(ctx, `SELECT is_active FROM public.indicators WHERE pulse_id = $1 AND id = 301`, pulseID).Scan(&active301); err != nil {
		t.Fatalf("failed to query updated indicator 301: %v", err)
	}
	if active301 {
		t.Fatal("expected indicator 301 is_active=false after update")
	}

	var val303 string
	if err := pool.QueryRow(ctx, `SELECT indicator FROM public.indicators WHERE pulse_id = $1 AND id = 303`, pulseID).Scan(&val303); err != nil {
		t.Fatalf("failed to query deduplicated indicator 303: %v", err)
	}
	if val303 != "final-303.invalid" {
		t.Fatalf("expected deduplicated indicator 303 value 'final-303.invalid', got %q", val303)
	}
}

func TestIntegration_SavePulseWithResult_NullModifiedAndIndicatorChange(t *testing.T) {
	pool := openTestPool(t)
	repo := NewPulseRepository(pool)

	pulseID := fmt.Sprintf("test-pulse-nullmod-%d", time.Now().UnixNano())
	cleanupTestPulse(t, pool, pulseID)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p := models.Pulse{
		ID:         pulseID,
		Name:       "Null Modified Pulse",
		AuthorName: "bob",
		TLP:        "green",
		Created:    "2026-01-01T00:00:00Z",
		Modified:   "", // stored as NULL
		Indicators: []models.Indicator{
			{ID: 401, Indicator: "198.51.100.10", Type: "IPv4", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
		},
	}

	res1, err := repo.SavePulseWithResult(ctx, p)
	if err != nil {
		t.Fatalf("first NULL-modified save failed: %v", err)
	}
	if res1.Outcome != PulseInserted {
		t.Fatalf("expected PulseInserted, got %+v", res1)
	}

	// Repeat NULL-modified pulse must be PulseUnchanged (not rewritten every run).
	res2, err := repo.SavePulseWithResult(ctx, p)
	if err != nil {
		t.Fatalf("second NULL-modified save failed: %v", err)
	}
	if res2.Outcome != PulseUnchanged {
		t.Fatalf("expected PulseUnchanged for identical NULL modified pulse, got %+v", res2)
	}

	// Non-NULL modified upgrades NULL modified.
	p.Modified = "2026-01-02T00:00:00Z"
	res3, err := repo.SavePulseWithResult(ctx, p)
	if err != nil {
		t.Fatalf("upgrade NULL->non-NULL modified failed: %v", err)
	}
	if res3.Outcome != PulseUpdated {
		t.Fatalf("expected PulseUpdated when modified becomes non-NULL, got %+v", res3)
	}

	// Indicator change with UNCHANGED modified must still trigger PulseUpdated via indicators_hash.
	p.Indicators[0].IsActive = 0
	res4, err := repo.SavePulseWithResult(ctx, p)
	if err != nil {
		t.Fatalf("indicator-change with unchanged modified failed: %v", err)
	}
	if res4.Outcome != PulseUpdated {
		t.Fatalf("expected PulseUpdated when indicator changed with unchanged modified, got %+v", res4)
	}

	var active401 bool
	if err := pool.QueryRow(ctx, `SELECT is_active FROM public.indicators WHERE pulse_id = $1 AND id = 401`, pulseID).Scan(&active401); err != nil {
		t.Fatalf("query indicator 401 failed: %v", err)
	}
	if active401 {
		t.Fatal("expected indicator 401 updated to is_active=false despite unchanged modified")
	}
}

func TestIntegration_CheckpointRepository(t *testing.T) {
	pool := openTestPool(t)
	cpRepo := NewCheckpointRepository(pool)

	source := fmt.Sprintf("test_source_%d", time.Now().UnixNano())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = pool.Exec(ctx, `DELETE FROM public.collector_checkpoints WHERE source = $1`, source)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	missing, err := cpRepo.GetCheckpoint(ctx, source)
	if err != nil {
		t.Fatalf("GetCheckpoint failed: %v", err)
	}
	if missing != nil {
		t.Fatalf("expected nil checkpoint before first save, got %+v", missing)
	}

	t1 := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	if err := cpRepo.SaveCheckpoint(ctx, Checkpoint{Source: source, LastModifiedSince: t1, SoftDeleteEnabled: false}); err != nil {
		t.Fatalf("SaveCheckpoint initial failed: %v", err)
	}

	got1, err := cpRepo.GetCheckpoint(ctx, source)
	if err != nil || got1 == nil {
		t.Fatalf("GetCheckpoint after save failed: cp=%+v err=%v", got1, err)
	}
	if !got1.LastModifiedSince.Equal(t1) || got1.SoftDeleteEnabled {
		t.Fatalf("unexpected checkpoint 1: %+v", got1)
	}

	t2 := t1.Add(15 * time.Minute)
	if err := cpRepo.SaveCheckpoint(ctx, Checkpoint{Source: source, LastModifiedSince: t2, SoftDeleteEnabled: true, MetadataBackfilled: true}); err != nil {
		t.Fatalf("SaveCheckpoint update failed: %v", err)
	}

	got2, err := NewCheckpointRepository(pool).GetCheckpoint(ctx, source)
	if err != nil || got2 == nil {
		t.Fatalf("GetCheckpoint from new repo instance failed: cp=%+v err=%v", got2, err)
	}
	if !got2.LastModifiedSince.Equal(t2) || !got2.SoftDeleteEnabled || !got2.MetadataBackfilled {
		t.Fatalf("unexpected checkpoint 2: %+v", got2)
	}
}

func TestIntegration_MetadataBackfillInPlaceAndStatus(t *testing.T) {
	pool := openTestPool(t)
	repo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	p1ID := "backfill-p1-" + suffix
	p2ID := "backfill-p2-" + suffix
	cleanupTestPulse(t, pool, p1ID)
	cleanupTestPulse(t, pool, p2ID)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Seed pre-004 rows (metadata_hash IS NULL) plus existing indicator row.
	indHash := computeIndicatorsHash([]models.Indicator{{ID: 1, Indicator: "192.0.2.5", Type: "IPv4", IsActive: 1}}, false)
	if _, err := pool.Exec(ctx, `
		INSERT INTO public.pulses (id, name, description, author_name, tlp, created, modified, indicators_hash)
		VALUES
			($1, 'Legacy Pulse 1', 'desc', 'alice', 'white', '2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z', $3),
			($2, 'Legacy Pulse 2', 'desc', 'bob', 'green', '2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z', NULL)
	`, p1ID, p2ID, indHash); err != nil {
		t.Fatalf("seed legacy pulses failed: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO public.indicators (id, pulse_id, indicator, type, is_active, created)
		VALUES (1, $1, '192.0.2.5', 'IPv4', true, '2026-01-01T00:00:00Z')
	`, p1ID); err != nil {
		t.Fatalf("seed legacy indicator failed: %v", err)
	}

	minMod, pending, err := repo.GetPendingMetadataBackfill(ctx)
	if err != nil {
		t.Fatalf("GetPendingMetadataBackfill failed: %v", err)
	}
	if pending < 2 || minMod == nil {
		t.Fatalf("expected >= 2 pending backfill rows and non-nil minMod, got pending=%d minMod=%v", pending, minMod)
	}

	// Re-fetch Legacy Pulse 1 with IDENTICAL modified and indicators_hash -> must update in place!
	res, err := repo.SavePulseWithResult(ctx, models.Pulse{
		ID:                p1ID,
		Name:              "Legacy Pulse 1",
		Description:       "desc",
		AuthorName:        "alice",
		TLP:               "white",
		Created:           "2026-01-01T00:00:00Z",
		Modified:          "2026-01-05T00:00:00Z",
		Tags:              []string{"phishing"},
		TargetedCountries: []string{"France"},
		Industries:        []string{"Finance"},
		MalwareFamilies:   []string{"XenoRAT"},
		AttackIDs:         []string{"T1566"},
		Adversary:         "Kimsuky",
		Indicators: []models.Indicator{
			{ID: 1, Indicator: "192.0.2.5", Type: "IPv4", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
		},
	})
	if err != nil {
		t.Fatalf("backfill SavePulseWithResult failed: %v", err)
	}
	if res.Outcome != PulseUpdated {
		t.Fatalf("expected PulseUpdated when metadata_hash was NULL, got %+v", res)
	}

	got, err := queryRepo.GetPulseByID(ctx, p1ID)
	if err != nil {
		t.Fatalf("GetPulseByID after backfill failed: %v", err)
	}
	if got.Adversary != "Kimsuky" || len(got.Tags) != 1 || got.Tags[0] != "phishing" || got.IndicatorCount != 1 {
		t.Fatalf("unexpected backfilled pulse: %+v", got)
	}

	// p2 was not fetched, so ListUnbackfilledPulses must report it!
	unbackfilledIDs, unbackfilledTotal, err := repo.ListUnbackfilledPulses(ctx, 20)
	if err != nil {
		t.Fatalf("ListUnbackfilledPulses failed: %v", err)
	}
	if unbackfilledTotal < 1 {
		t.Fatalf("expected at least 1 unbackfilled pulse (%s), got %d", p2ID, unbackfilledTotal)
	}
	foundP2 := false
	for _, id := range unbackfilledIDs {
		if id == p2ID {
			foundP2 = true
		}
		if id == p1ID {
			t.Fatalf("p1 (%s) should already be backfilled, still in unbackfilled list: %v", p1ID, unbackfilledIDs)
		}
	}
	if !foundP2 {
		t.Fatalf("expected %s in unbackfilled list, got %v", p2ID, unbackfilledIDs)
	}
}

func TestIntegration_OutboxTransactionalWriteOrderingAndRetry(t *testing.T) {
	pool := openTestPool(t)
	pulseRepo := NewPulseRepository(pool)
	outboxRepo := NewOutboxRepository(pool)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pulseA := models.Pulse{
		ID:          "outbox-a-" + suffix,
		Name:        "Outbox Pulse A",
		Description: "First version",
		AuthorName:  "alice",
		TLP:         "white",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-02T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 1, Indicator: "192.0.2.10", Type: "IPv4", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
		},
	}
	pulseB := models.Pulse{
		ID:          "outbox-b-" + suffix,
		Name:        "Outbox Pulse B",
		Description: "Independent pulse",
		AuthorName:  "bob",
		TLP:         "green",
		Created:     "2026-01-01T00:00:00Z",
		Modified:    "2026-01-02T00:00:00Z",
	}
	cleanupTestPulse(t, pool, pulseA.ID)
	cleanupTestPulse(t, pool, pulseB.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Insert pulseA -> emits 1 pulse.created outbox row.
	if res, err := pulseRepo.SavePulseWithResult(ctx, pulseA); err != nil || res.Outcome != PulseInserted {
		t.Fatalf("insert pulseA failed: res=%+v err=%v", res, err)
	}

	// Identical re-save (PulseUnchanged) -> must NOT emit another outbox row.
	if res, err := pulseRepo.SavePulseWithResult(ctx, pulseA); err != nil || res.Outcome != PulseUnchanged {
		t.Fatalf("unchanged save pulseA unexpected: res=%+v err=%v", res, err)
	}

	// Update pulseA -> emits pulse.updated outbox row.
	pulseA.Modified = "2026-01-03T00:00:00Z"
	pulseA.Description = "Updated version"
	if res, err := pulseRepo.SavePulseWithResult(ctx, pulseA); err != nil || res.Outcome != PulseUpdated {
		t.Fatalf("update pulseA failed: res=%+v err=%v", res, err)
	}

	// Insert unrelated pulseB -> emits pulse.created outbox row.
	if res, err := pulseRepo.SavePulseWithResult(ctx, pulseB); err != nil || res.Outcome != PulseInserted {
		t.Fatalf("insert pulseB failed: res=%+v err=%v", res, err)
	}

	// Verify 2 rows for pulseA with unique event_ids and compact payload (no indicators list).
	rows, err := pool.Query(ctx, `SELECT id, event_id, event_type, payload FROM public.outbox_events WHERE pulse_id = $1 ORDER BY id ASC`, pulseA.ID)
	if err != nil {
		t.Fatalf("query pulseA outbox failed: %v", err)
	}
	type rowData struct {
		id        int64
		eventID   string
		eventType string
		payload   []byte
	}
	var aRows []rowData
	for rows.Next() {
		var r rowData
		if err := rows.Scan(&r.id, &r.eventID, &r.eventType, &r.payload); err != nil {
			rows.Close()
			t.Fatalf("scan pulseA outbox failed: %v", err)
		}
		aRows = append(aRows, r)
	}
	rows.Close()
	if len(aRows) != 2 {
		t.Fatalf("expected 2 outbox rows for pulseA (no row on unchanged), got %d", len(aRows))
	}
	if aRows[0].eventType != models.PulseEventCreated || aRows[1].eventType != models.PulseEventUpdated {
		t.Fatalf("unexpected event types: %s, %s", aRows[0].eventType, aRows[1].eventType)
	}
	if aRows[0].eventID == "" || aRows[0].eventID == aRows[1].eventID {
		t.Fatalf("expected unique non-empty event_ids, got %q and %q", aRows[0].eventID, aRows[1].eventID)
	}
	var envelope map[string]any
	if err := json.Unmarshal(aRows[0].payload, &envelope); err != nil {
		t.Fatalf("unmarshal payload failed: %v", err)
	}
	if _, hasInds := envelope["indicators"]; hasInds {
		t.Fatalf("outbox payload must not embed full indicator array: %s", string(aRows[0].payload))
	}

	// Head-of-line fetch returns pulseA's first event and pulseB's event, holding pulseA's second event.
	due, err := outboxRepo.FetchDueOutboxEvents(ctx, 20)
	if err != nil {
		t.Fatalf("FetchDueOutboxEvents failed: %v", err)
	}
	dueByPulse := make(map[string]models.OutboxEvent)
	for _, ev := range due {
		if ev.PulseID == pulseA.ID || ev.PulseID == pulseB.ID {
			if _, dup := dueByPulse[ev.PulseID]; dup {
				t.Fatalf("expected at most 1 head-of-line event per pulse, got duplicate for %s", ev.PulseID)
			}
			dueByPulse[ev.PulseID] = ev
		}
	}
	if dueByPulse[pulseA.ID].ID != aRows[0].id || dueByPulse[pulseB.ID].PulseID != pulseB.ID {
		t.Fatalf("unexpected head-of-line due events: %+v", dueByPulse)
	}

	// Fail pulseA event #1 with future backoff -> FetchDueOutboxEvents must NOT release pulseA event #2!
	future := time.Now().UTC().Add(5 * time.Minute)
	if err := outboxRepo.MarkOutboxEventFailed(ctx, aRows[0].id, "broker refused", future); err != nil {
		t.Fatalf("MarkOutboxEventFailed failed: %v", err)
	}
	dueAfterFail, err := outboxRepo.FetchDueOutboxEvents(ctx, 20)
	if err != nil {
		t.Fatalf("FetchDueOutboxEvents after failure failed: %v", err)
	}
	for _, ev := range dueAfterFail {
		if ev.PulseID == pulseA.ID {
			t.Fatalf("expected pulseA event #2 to remain blocked behind failed event #1, got id=%d", ev.ID)
		}
	}

	// Expire backoff for event #1, deliver it via MarkOutboxEventSent -> event #2 becomes due next.
	if _, err := pool.Exec(ctx, `UPDATE public.outbox_events SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE id = $1`, aRows[0].id); err != nil {
		t.Fatalf("rewind next_attempt_at failed: %v", err)
	}
	dueRetry, err := outboxRepo.FetchDueOutboxEvents(ctx, 20)
	if err != nil {
		t.Fatalf("FetchDueOutboxEvents retry failed: %v", err)
	}
	var retriedFirst bool
	for _, ev := range dueRetry {
		if ev.ID == aRows[0].id {
			retriedFirst = true
			if ev.Attempts != 1 || ev.LastError != "broker refused" {
				t.Fatalf("expected attempts=1 and last_error persisted, got attempts=%d last_error=%q", ev.Attempts, ev.LastError)
			}
		}
	}
	if !retriedFirst {
		t.Fatalf("expected pulseA event #1 (%d) to be due again after backoff elapsed", aRows[0].id)
	}

	if err := outboxRepo.MarkOutboxEventSent(ctx, aRows[0].id); err != nil {
		t.Fatalf("MarkOutboxEventSent failed: %v", err)
	}
	dueSecond, err := outboxRepo.FetchDueOutboxEvents(ctx, 20)
	if err != nil {
		t.Fatalf("FetchDueOutboxEvents for second event failed: %v", err)
	}
	var unlockedSecond bool
	for _, ev := range dueSecond {
		if ev.ID == aRows[1].id {
			unlockedSecond = true
		}
	}
	if !unlockedSecond {
		t.Fatalf("expected pulseA event #2 (%d) to unlock once event #1 was marked sent", aRows[1].id)
	}
}
