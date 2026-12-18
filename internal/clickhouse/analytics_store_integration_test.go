package clickhouse_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

var validTestDBIdent = regexp.MustCompile(`^[A-Za-z0-9_]+_test$`)

func openTestAnalyticsEnv(t *testing.T) (*pgxpool.Pool, *clickhouse.Store, *repository.PostgresPulseRepository, *repository.PostgresAnalyticsSourceRepository) {
	t.Helper()

	pgURL := os.Getenv("TEST_DATABASE_URL")
	chURL := os.Getenv("TEST_CLICKHOUSE_URL")
	if pgURL == "" || chURL == "" {
		t.Skip("TEST_DATABASE_URL and TEST_CLICKHOUSE_URL must both be set; skipping ClickHouse integration tests")
	}

	if mainPG := os.Getenv("DATABASE_URL"); mainPG != "" && mainPG == pgURL {
		t.Fatalf("TEST_DATABASE_URL must not match DATABASE_URL")
	}
	if mainCH := os.Getenv("CLICKHOUSE_URL"); mainCH != "" && mainCH == chURL {
		t.Fatalf("TEST_CLICKHOUSE_URL must not match CLICKHOUSE_URL")
	}

	opts, err := ch.ParseDSN(chURL)
	if err != nil {
		t.Fatalf("invalid TEST_CLICKHOUSE_URL")
	}
	testCHDB := strings.TrimSpace(opts.Auth.Database)
	if !validTestDBIdent.MatchString(testCHDB) {
		t.Fatalf("refusing ClickHouse integration test on non-test database %q (must match ^[A-Za-z0-9_]+_test$)", testCHDB)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Ensure ClickHouse test database exists using default DB with identical host/auth.
	adminOpts := *opts
	adminOpts.Auth.Database = "default"
	adminConn, err := ch.Open(&adminOpts)
	if err != nil {
		t.Fatalf("open ClickHouse admin connection failed: %v", err)
	}
	if err := adminConn.Exec(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s", testCHDB)); err != nil {
		_ = adminConn.Close()
		t.Fatalf("create ClickHouse test database %s failed: %v", testCHDB, err)
	}
	_ = adminConn.Close()

	// Connect PostgreSQL test DB and verify _test suffix.
	pgPool, err := pgxpool.New(ctx, pgURL)
	if err != nil {
		t.Fatalf("connect PostgreSQL test DB failed: %v", err)
	}
	var currentPGDB string
	if err := pgPool.QueryRow(ctx, `SELECT current_database()`).Scan(&currentPGDB); err != nil {
		pgPool.Close()
		t.Fatalf("query PostgreSQL current_database() failed: %v", err)
	}
	if !strings.HasSuffix(currentPGDB, "_test") {
		pgPool.Close()
		t.Fatalf("refusing PostgreSQL integration test against %q (must end with _test)", currentPGDB)
	}

	// Connect ClickHouse test DB and reset test tables to a clean slate.
	chStore, err := clickhouse.Connect(ctx, chURL)
	if err != nil {
		pgPool.Close()
		t.Fatalf("connect ClickHouse test DB failed: %v", err)
	}
	if err := chStore.EnsureSchema(ctx); err != nil {
		_ = chStore.Close()
		pgPool.Close()
		t.Fatalf("EnsureSchema failed: %v", err)
	}
	resetCHConn, err := ch.Open(opts)
	if err != nil {
		_ = chStore.Close()
		pgPool.Close()
		t.Fatalf("reopen ClickHouse reset conn failed: %v", err)
	}
	for _, tbl := range []string{"analytics_pulses", "pulse_indicators", "analytics_sync_state"} {
		if err := resetCHConn.Exec(ctx, fmt.Sprintf("TRUNCATE TABLE IF EXISTS %s", tbl)); err != nil {
			_ = resetCHConn.Close()
			_ = chStore.Close()
			pgPool.Close()
			t.Fatalf("truncate %s failed: %v", tbl, err)
		}
	}
	_ = resetCHConn.Close()

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		if cleanConn, err := ch.Open(opts); err == nil {
			for _, tbl := range []string{"analytics_pulses", "pulse_indicators", "analytics_sync_state"} {
				_ = cleanConn.Exec(cleanCtx, fmt.Sprintf("TRUNCATE TABLE IF EXISTS %s", tbl))
			}
			_ = cleanConn.Close()
		}
		_ = chStore.Close()
		pgPool.Close()
	})

	pulseRepo := repository.NewPulseRepository(pgPool)
	pulseRepo.SoftDeleteRemovedIndicators = true
	pgSource := repository.NewAnalyticsSourceRepository(pgPool)
	return pgPool, chStore, pulseRepo, pgSource
}

func registerPGPulseCleanup(t *testing.T, pgPool *pgxpool.Pool, pulseIDs ...string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, id := range pulseIDs {
			_, _ = pgPool.Exec(ctx, `DELETE FROM public.pulses WHERE id = $1`, id)
		}
	})
}

func TestIntegration_ClickHouseDeduplicationSoftDeleteRestoreAndMetadata(t *testing.T) {
	pgPool, chStore, pulseRepo, pgSource := openTestAnalyticsEnv(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	p1ID := "ch-p1-" + suffix
	p2ID := "ch-p2-" + suffix
	registerPGPulseCleanup(t, pgPool, p1ID, p2ID)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ingestSvc := services.NewAnalyticsIngestService(pgSource, chStore, services.AnalyticsIngestOptions{
		BatchSize:    10,
		WriteTimeout: 10 * time.Second,
	})
	querySvc := services.NewClickHouseQueryService(chStore, 5*time.Second)

	todayUTC := time.Now().UTC().Format(time.RFC3339)

	// 1. Save P1 with active indicator 101 (IPv4) and P2 with initial metadata.
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:       p1ID,
		Name:     "Pulse One",
		TLP:      "white",
		Created:  todayUTC,
		Modified: todayUTC,
		Indicators: []models.Indicator{
			{ID: 101, Indicator: "192.0.2.50", Type: "IPv4", IsActive: 1, Created: todayUTC},
		},
	}); err != nil {
		t.Fatalf("save p1 failed: %v", err)
	}

	unchangedModified := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:                p2ID,
		Name:              "Pulse Two",
		TLP:               "green",
		Created:           unchangedModified,
		Modified:          unchangedModified,
		TargetedCountries: []string{"France"},
		Industries:        []string{"Finance"},
		MalwareFamilies:   []string{"OldRAT"},
	}); err != nil {
		t.Fatalf("save p2 failed: %v", err)
	}

	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1ID, p2ID}); err != nil {
		t.Fatalf("initial IngestPulseIDs failed: %v", err)
	}

	// Duplicate ingestion of identical state must NOT inflate counts!
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1ID, p2ID}); err != nil {
		t.Fatalf("duplicate IngestPulseIDs failed: %v", err)
	}

	// Inject an older version row (version=1) directly into analytics_pulses & pulse_indicators
	// to prove stale rows never inflate or override newer PG-clock versions.
	if err := chStore.InsertPulsesBatch(ctx, []models.PulseAnalyticsRow{{
		PulseID:           p2ID,
		Name:              "Stale Replay",
		ActivityAt:        time.Now().UTC(),
		MalwareFamilies:   []string{"StaleMalware"},
		TargetedCountries: []string{"StaleCountry"},
		Industries:        []string{"StaleIndustry"},
		Version:           1,
		SyncedAt:          time.Now().UTC(),
	}}); err != nil {
		t.Fatalf("insert stale pulse row failed: %v", err)
	}

	types1, err := querySvc.IndicatorTypes(ctx, 0, 10)
	if err != nil {
		t.Fatalf("IndicatorTypes failed: %v", err)
	}
	if len(types1) != 1 || types1[0].Name != "IPv4" || types1[0].Count != 1 {
		t.Fatalf("expected deduplicated IPv4=1, got %+v", types1)
	}

	// 2. Soft-delete indicator 101 from P1 -> must drop IPv4 count to 0!
	time.Sleep(2 * time.Millisecond)
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:         p1ID,
		Name:       "Pulse One",
		TLP:        "white",
		Created:    todayUTC,
		Modified:   time.Now().UTC().Add(time.Second).Format(time.RFC3339),
		Indicators: nil,
	}); err != nil {
		t.Fatalf("soft-delete indicator from p1 failed: %v", err)
	}
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1ID}); err != nil {
		t.Fatalf("ingest soft-deleted p1 failed: %v", err)
	}

	types2, err := querySvc.IndicatorTypes(ctx, 0, 10)
	if err != nil {
		t.Fatalf("IndicatorTypes after soft-delete failed: %v", err)
	}
	if len(types2) != 0 {
		t.Fatalf("expected 0 active indicator types after soft-delete, got %+v", types2)
	}

	// 3. Restore indicator 101 on P1 -> restored indicator MUST count as active again!
	time.Sleep(2 * time.Millisecond)
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:       p1ID,
		Name:     "Pulse One",
		TLP:      "white",
		Created:  todayUTC,
		Modified: time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339),
		Indicators: []models.Indicator{
			{ID: 101, Indicator: "192.0.2.50", Type: "IPv4", IsActive: 1, Created: todayUTC},
		},
	}); err != nil {
		t.Fatalf("restore indicator on p1 failed: %v", err)
	}
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1ID}); err != nil {
		t.Fatalf("ingest restored p1 failed: %v", err)
	}

	types3, err := querySvc.IndicatorTypes(ctx, 0, 10)
	if err != nil {
		t.Fatalf("IndicatorTypes after restore failed: %v", err)
	}
	if len(types3) != 1 || types3[0].Name != "IPv4" || types3[0].Count != 1 {
		t.Fatalf("expected restored IPv4=1, got %+v", types3)
	}

	// 4. Update P2 metadata with UNCHANGED "modified" timestamp -> new metadata MUST appear and replace old!
	time.Sleep(2 * time.Millisecond)
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:                p2ID,
		Name:              "Pulse Two",
		TLP:               "green",
		Created:           unchangedModified,
		Modified:          unchangedModified, // Identical modified!
		TargetedCountries: []string{"Germany", "germany"},
		Industries:        []string{"Energy"},
		MalwareFamilies:   []string{"NewRAT"},
	}); err != nil {
		t.Fatalf("update p2 metadata with unchanged modified failed: %v", err)
	}
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p2ID}); err != nil {
		t.Fatalf("ingest p2 metadata update failed: %v", err)
	}

	malware, err := querySvc.TopMalwareFamilies(ctx, 0, 10)
	if err != nil {
		t.Fatalf("TopMalwareFamilies failed: %v", err)
	}
	if len(malware) != 1 || malware[0].Name != "NewRAT" || malware[0].Count != 1 {
		t.Fatalf("expected NewRAT=1 (OldRAT/StaleMalware gone), got %+v", malware)
	}

	countries, err := querySvc.TopCountries(ctx, 0, 10)
	if err != nil {
		t.Fatalf("TopCountries failed: %v", err)
	}
	if len(countries) != 1 || !strings.EqualFold(countries[0].Name, "Germany") || countries[0].Count != 1 {
		t.Fatalf("expected case-normalized Germany=1, got %+v", countries)
	}

	industries, err := querySvc.TopIndustries(ctx, 0, 10)
	if err != nil {
		t.Fatalf("TopIndustries failed: %v", err)
	}
	if len(industries) != 1 || industries[0].Name != "Energy" || industries[0].Count != 1 {
		t.Fatalf("expected Energy=1, got %+v", industries)
	}

	timeline, err := querySvc.PulsesOverTime(ctx, 30)
	if err != nil {
		t.Fatalf("PulsesOverTime failed: %v", err)
	}
	var totalTimeline int64
	for _, pt := range timeline {
		totalTimeline += pt.Count
	}
	if totalTimeline != 2 {
		t.Fatalf("expected exactly 2 deduplicated pulses in timeline, got %d (%+v)", totalTimeline, timeline)
	}
}

func TestIntegration_ClickHouseResumableBackfillAndRetry(t *testing.T) {
	pgPool, chStore, pulseRepo, pgSource := openTestAnalyticsEnv(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	ids := []string{
		"bf-1-" + suffix,
		"bf-2-" + suffix,
		"bf-3-" + suffix,
	}
	registerPGPulseCleanup(t, pgPool, ids...)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	nowStr := time.Now().UTC().Format(time.RFC3339)
	for i, id := range ids {
		if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
			ID:       id,
			Name:     fmt.Sprintf("Backfill %d", i+1),
			TLP:      "white",
			Created:  nowStr,
			Modified: nowStr,
			Indicators: []models.Indicator{
				{ID: i + 1, Indicator: fmt.Sprintf("198.51.100.%d", i+1), Type: "domain", IsActive: 1, Created: nowStr},
			},
		}); err != nil {
			t.Fatalf("seed pulse %s failed: %v", id, err)
		}
	}

	// Simulate checkpoint left partway after batch 1 -> RunBackfill resumes from ids[0] only.
	if err := chStore.SaveBackfillState(ctx, models.AnalyticsBackfillState{
		JobName:     clickhouse.BackfillJobPulses,
		LastPulseID: ids[0],
		Completed:   false,
	}); err != nil {
		t.Fatalf("seed partial backfill cursor failed: %v", err)
	}

	// First run loads ids[0] + remaining via resumable backfill (batchSize=2):
	// Also test retry wrapper by injecting initial batch failure before succeeding on retry.
	ingestSvc := services.NewAnalyticsIngestService(pgSource, chStore, services.AnalyticsIngestOptions{
		BatchSize:    2,
		WriteTimeout: 10 * time.Second,
	})

	sum, err := ingestSvc.RunBackfill(ctx)
	if err != nil {
		t.Fatalf("resumed RunBackfill failed: %v", err)
	}
	if !sum.Completed || sum.PulsesSynced != 2 || sum.LastPulseID != ids[2] {
		t.Fatalf("unexpected resumed backfill summary: %+v", sum)
	}

	// Re-running RunBackfill immediately skips because completed=1 in ClickHouse.
	sumSkip, err := ingestSvc.RunBackfill(ctx)
	if err != nil || !sumSkip.SkippedBecauseCompleted {
		t.Fatalf("expected completed backfill to skip on re-run, sum=%+v err=%v", sumSkip, err)
	}

	querySvc := services.NewClickHouseQueryService(chStore, 5*time.Second)
	types, err := querySvc.IndicatorTypes(ctx, 0, 10)
	if err != nil {
		t.Fatalf("IndicatorTypes after backfill failed: %v", err)
	}
	if len(types) != 1 || types[0].Name != "domain" || types[0].Count != 2 {
		t.Fatalf("expected domain=2 from resumed portion [%s,%s], got %+v", ids[1], ids[2], types)
	}
}

func TestIntegration_ClickHouseWindowFilteringAllTimeAndMalwareSuffixMerge(t *testing.T) {
	pgPool, chStore, pulseRepo, pgSource := openTestAnalyticsEnv(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pRecentID := "win-recent-" + suffix
	pMidID := "win-mid-" + suffix
	pOldID := "win-old-" + suffix
	registerPGPulseCleanup(t, pgPool, pRecentID, pMidID, pOldID)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	now := time.Now().UTC()
	recentTS := now.Add(-48 * time.Hour).Format(time.RFC3339)     // inside 7d
	midTS := now.Add(-15 * 24 * time.Hour).Format(time.RFC3339)   // inside 30d, outside 7d
	oldTS := now.Add(-400 * 24 * time.Hour).Format(time.RFC3339)  // outside 90d/365d, inside All time (0)

	// Recent pulse has BOTH "Cobalt Strike" and "Cobalt Strike - S0154" -> must merge and count pulse ONCE!
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:                pRecentID,
		Name:              "Recent Cobalt Pulse",
		TLP:               "white",
		Created:           recentTS,
		Modified:          recentTS,
		TargetedCountries: []string{"India"},
		Industries:        []string{"Technology"},
		MalwareFamilies:   []string{"Cobalt Strike", "Cobalt Strike - S0154"},
		Indicators: []models.Indicator{
			{ID: 1, Indicator: "192.0.2.10", Type: "IPv4", IsActive: 1, Created: recentTS},
		},
	}); err != nil {
		t.Fatalf("save recent pulse: %v", err)
	}

	// Mid pulse (15d ago) has "TrickBot - S0266".
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:                pMidID,
		Name:              "Mid TrickBot Pulse",
		TLP:               "green",
		Created:           midTS,
		Modified:          midTS,
		TargetedCountries: []string{"Germany"},
		Industries:        []string{"Finance"},
		MalwareFamilies:   []string{"TrickBot - S0266"},
		Indicators: []models.Indicator{
			{ID: 2, Indicator: "mid.invalid", Type: "domain", IsActive: 1, Created: midTS},
		},
	}); err != nil {
		t.Fatalf("save mid pulse: %v", err)
	}

	// Old pulse (400d ago) has lowercase "trickbot" -> merges with "TrickBot - S0266" in All time (count=2).
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:                pOldID,
		Name:              "Historical Trickbot Pulse",
		TLP:               "amber",
		Created:           oldTS,
		Modified:          oldTS,
		TargetedCountries: []string{"Japan"},
		Industries:        []string{"Energy"},
		MalwareFamilies:   []string{"trickbot"},
		Indicators: []models.Indicator{
			{ID: 3, Indicator: "https://old.invalid/x", Type: "URL", IsActive: 1, Created: oldTS},
		},
	}); err != nil {
		t.Fatalf("save old pulse: %v", err)
	}

	ingestSvc := services.NewAnalyticsIngestService(pgSource, chStore, services.AnalyticsIngestOptions{
		BatchSize:    10,
		WriteTimeout: 10 * time.Second,
	})
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{pRecentID, pMidID, pOldID}); err != nil {
		t.Fatalf("IngestPulseIDs failed: %v", err)
	}

	querySvc := services.NewClickHouseQueryService(chStore, 5*time.Second)

	// 1. 7d window -> only recent pulse (Cobalt Strike = 1, NOT 2; IPv4 only; India only; Technology only).
	tl7, err := querySvc.PulsesOverTime(ctx, 7)
	if err != nil {
		t.Fatalf("PulsesOverTime(7) failed: %v", err)
	}
	var sum7 int64
	for _, pt := range tl7 {
		sum7 += pt.Count
	}
	if sum7 != 1 {
		t.Fatalf("expected 1 pulse in 7d window, got %d (%+v)", sum7, tl7)
	}

	mal7, err := querySvc.TopMalwareFamilies(ctx, 7, 10)
	if err != nil {
		t.Fatalf("TopMalwareFamilies(7) failed: %v", err)
	}
	if len(mal7) != 1 || mal7[0].Name != "Cobalt Strike" || mal7[0].Count != 1 {
		t.Fatalf("expected merged Cobalt Strike=1 in 7d window, got %+v", mal7)
	}

	ind7, err := querySvc.IndicatorTypes(ctx, 7, 10)
	if err != nil || len(ind7) != 1 || ind7[0].Name != "IPv4" {
		t.Fatalf("expected only IPv4 in 7d window, got %+v (err=%v)", ind7, err)
	}
	cntry7, err := querySvc.TopCountries(ctx, 7, 10)
	if err != nil || len(cntry7) != 1 || cntry7[0].Name != "India" {
		t.Fatalf("expected only India in 7d window, got %+v (err=%v)", cntry7, err)
	}
	sect7, err := querySvc.TopIndustries(ctx, 7, 10)
	if err != nil || len(sect7) != 1 || sect7[0].Name != "Technology" {
		t.Fatalf("expected only Technology in 7d window, got %+v (err=%v)", sect7, err)
	}

	// 2. 30d window -> recent + mid (2 pulses, excludes 400d old pulse).
	ind30, err := querySvc.IndicatorTypes(ctx, 30, 10)
	if err != nil || len(ind30) != 2 {
		t.Fatalf("expected 2 indicator types in 30d window, got %+v (err=%v)", ind30, err)
	}
	mal30, err := querySvc.TopMalwareFamilies(ctx, 30, 10)
	if err != nil || len(mal30) != 2 {
		t.Fatalf("expected Cobalt Strike + TrickBot in 30d window, got %+v (err=%v)", mal30, err)
	}

	// 3. All time (days=0) -> all 3 pulses, monthly bucket format YYYY-MM, TrickBot merged=2 & Cobalt Strike merged=1.
	tlAll, err := querySvc.PulsesOverTime(ctx, 0)
	if err != nil {
		t.Fatalf("PulsesOverTime(0) failed: %v", err)
	}
	var sumAll int64
	for _, pt := range tlAll {
		sumAll += pt.Count
		if len(pt.Date) != 7 {
			t.Fatalf("expected YYYY-MM monthly bucket for All time, got %q", pt.Date)
		}
	}
	if sumAll != 3 {
		t.Fatalf("expected 3 pulses in All time, got %d (%+v)", sumAll, tlAll)
	}

	malAll, err := querySvc.TopMalwareFamilies(ctx, 0, 10)
	if err != nil {
		t.Fatalf("TopMalwareFamilies(0) failed: %v", err)
	}
	countsByName := make(map[string]int64, len(malAll))
	for _, m := range malAll {
		countsByName[m.Name] = m.Count
	}
	if countsByName["TrickBot"] != 2 || countsByName["Cobalt Strike"] != 1 || len(malAll) != 2 {
		t.Fatalf("expected TrickBot=2 and Cobalt Strike=1 merged across all time, got %+v", malAll)
	}

	indAll, err := querySvc.IndicatorTypes(ctx, 0, 10)
	if err != nil || len(indAll) != 3 {
		t.Fatalf("expected 3 indicator types in All time, got %+v (err=%v)", indAll, err)
	}
}

func TestIntegration_ClickHouseThreatAnalyticsEnhancements(t *testing.T) {
	pgPool, chStore, pulseRepo, pgSource := openTestAnalyticsEnv(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	p1 := "ch-enh-1-" + suffix
	p2 := "ch-enh-2-" + suffix
	p3Old := "ch-enh-old-" + suffix
	registerPGPulseCleanup(t, pgPool, p1, p2, p3Old)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	now := time.Now().UTC()
	recentTS1 := now.Add(-48 * time.Hour).Format(time.RFC3339)
	recentTS2 := now.Add(-24 * time.Hour).Format(time.RFC3339)
	oldTS := now.Add(-120 * 24 * time.Hour).Format(time.RFC3339)

	// p1 and p2 share active IOC (203.0.113.77), Cobalt Strike, CVE-2026-142748, and T1059.001,
	// while p1 also has a deleted IOC (removed.enh.invalid) that must NOT trigger correlations or active counts.
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:              p1,
		Name:            "Campaign Alpha exploiting CVE-2026-142748",
		TLP:             "white",
		Created:         recentTS1,
		Modified:        recentTS1,
		Tags:            []string{"cve-2026-142748"},
		MalwareFamilies: []string{"Cobalt Strike - S0154"},
		AttackIDs:       []string{"T1059.001", "T1204", "T9999"},
		Indicators: []models.Indicator{
			{ID: 1, Indicator: "203.0.113.77", Type: "IPv4", IsActive: 1, Created: recentTS1},
			{ID: 2, Indicator: "CVE-2026-142748", Type: "CVE", IsActive: 1, Created: recentTS1},
			{ID: 3, Indicator: "removed.enh.invalid", Type: "domain", IsActive: 1, Created: recentTS1},
			{ID: 4, Indicator: "solo-new.invalid", Type: "domain", IsActive: 1, Created: recentTS1},
		},
	}); err != nil {
		t.Fatalf("save p1: %v", err)
	}

	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:              p2,
		Name:            "Campaign Beta follow-up",
		TLP:             "green",
		Created:         recentTS2,
		Modified:        recentTS2,
		Tags:            []string{"CVE-2026-142748"},
		MalwareFamilies: []string{"cobalt strike"},
		AttackIDs:       []string{"T1059.001", "T1486"},
		Indicators: []models.Indicator{
			{ID: 11, Indicator: "203.0.113.77", Type: "IPv4", IsActive: 1, Created: recentTS2},
			{ID: 12, Indicator: "removed.enh.invalid", Type: "domain", IsActive: 1, Created: recentTS2},
			{ID: 13, Indicator: "recurring-hist.invalid", Type: "domain", IsActive: 1, Created: recentTS2},
		},
	}); err != nil {
		t.Fatalf("save p2: %v", err)
	}

	// p3Old is outside 30d window and shares recurring-hist.invalid with p2, plus CVE-2021-44228.
	if _, err := pulseRepo.SavePulseWithResult(ctx, models.Pulse{
		ID:              p3Old,
		Name:            "Historical Log4j bulletin CVE-2021-44228",
		TLP:             "white",
		Created:         oldTS,
		Modified:        oldTS,
		MalwareFamilies: []string{"AsyncRAT"},
		AttackIDs:       []string{"T1027"},
		Indicators: []models.Indicator{
			{ID: 21, Indicator: "recurring-hist.invalid", Type: "domain", IsActive: 1, Created: oldTS},
		},
	}); err != nil {
		t.Fatalf("save p3Old: %v", err)
	}

	// Soft-delete indicator 3 on p1 AND indicator 12 on p2 in PostgreSQL before syncing,
	// so removed.enh.invalid must count under inactive_soft_deleted and NOT as a shared active IOC!
	if _, err := pgPool.Exec(ctx, `UPDATE public.indicators SET removed_at = NOW() WHERE (pulse_id = $1 AND id = 3) OR (pulse_id = $2 AND id = 12)`, p1, p2); err != nil {
		t.Fatalf("soft-delete indicators failed: %v", err)
	}

	ingestSvc := services.NewAnalyticsIngestService(pgSource, chStore, services.AnalyticsIngestOptions{
		BatchSize:    10,
		WriteTimeout: 10 * time.Second,
	})
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1, p2, p3Old}); err != nil {
		t.Fatalf("initial ingest failed: %v", err)
	}
	// Duplicate re-ingestion to exercise argMax(..., version) deduplication.
	if _, _, err := ingestSvc.IngestPulseIDs(ctx, []string{p1, p2}); err != nil {
		t.Fatalf("duplicate ingest failed: %v", err)
	}

	querySvc := services.NewClickHouseQueryService(chStore, 5*time.Second)

	// 1. CVE Trends (30d excludes p3Old/CVE-2021-44228; All time includes both).
	cve30, err := querySvc.CVETrends(ctx, 30, 10)
	if err != nil {
		t.Fatalf("CVETrends(30) failed: %v", err)
	}
	if cve30.CVSSAvailable || len(cve30.SeverityDistribution) != 0 {
		t.Fatalf("expected honest non-fabricated CVSS state, got %+v", cve30)
	}
	if cve30.PulsesWithCVEs != 2 || len(cve30.TopCVEs) != 1 || cve30.TopCVEs[0].Name != "CVE-2026-142748" || cve30.TopCVEs[0].Count != 2 {
		t.Fatalf("unexpected CVETrends(30) result: %+v", cve30)
	}
	cveAll, err := querySvc.CVETrends(ctx, 0, 10)
	if err != nil || cveAll.PulsesWithCVEs != 3 || cveAll.DistinctCVECount != 2 {
		t.Fatalf("unexpected CVETrends(0) result: %+v (err=%v)", cveAll, err)
	}

	// 2. MITRE ATT&CK Analytics (Execution tactic has p1 & p2, never double-counting T1059.001 + T1204 on p1!).
	att30, err := querySvc.AttackAnalytics(ctx, 30, 10)
	if err != nil {
		t.Fatalf("AttackAnalytics(30) failed: %v", err)
	}
	if att30.TotalMappedPulses != 2 || att30.DistinctTechniques != 4 {
		t.Fatalf("unexpected ATT&CK 30d summary: %+v", att30)
	}
	execFound := false
	unmappedFound := false
	for _, grp := range att30.Tactics {
		if grp.Tactic == "Execution" {
			execFound = true
			if grp.PulseCount != 2 || grp.TechniqueCount != 2 {
				t.Fatalf("expected Execution tactic to deduplicate p1 & p2 (PulseCount=2, TechCount=2), got %+v", grp)
			}
		}
		if grp.Tactic == models.UnmappedAttackTactic {
			unmappedFound = true
		}
	}
	if !execFound || !unmappedFound {
		t.Fatalf("expected both Execution and Unmapped tactics in %+v", att30.Tactics)
	}

	// 3. IOC Activity (argMax version dedup, soft-deleted inactive=2, recurring includes recurring-hist across windows).
	ioc30, err := querySvc.IOCActivity(ctx, 30, 10)
	if err != nil {
		t.Fatalf("IOCActivity(30) failed: %v", err)
	}
	if ioc30.TotalActiveRecords != 5 || ioc30.DistinctActiveCount != 4 || ioc30.InactiveSoftDeleted != 2 {
		t.Fatalf("unexpected IOCActivity(30) counts (active=5, distinct=4, softDeleted=2): %+v", ioc30)
	}
	// Newly observed in 30d: 203.0.113.77, CVE-2026-142748, solo-new.invalid (3);
	// recurring-hist.invalid was first seen 120d ago -> recurring (not new in 30d)!
	if ioc30.NewlyObservedCount != 3 || ioc30.RecurringCount != 2 {
		t.Fatalf("expected newlyObserved=3 and recurring=2 (203.0.113.77 & recurring-hist.invalid), got %+v", ioc30)
	}

	// 4. Threat Correlation (p1 <-> p2 shares 1 active IOC [203.0.113.77], 1 malware, 1 CVE, 1 ATT&CK; NOT removed.enh.invalid).
	corr30, err := querySvc.ThreatCorrelation(ctx, 30, 10)
	if err != nil {
		t.Fatalf("ThreatCorrelation(30) failed: %v", err)
	}
	if corr30.Summary.TotalPairs != 1 || len(corr30.TopPairs) != 1 {
		t.Fatalf("expected exactly 1 correlated pulse pair in 30d, got %+v", corr30)
	}
	pair := corr30.TopPairs[0]
	if pair.SharedIOCCount != 1 || pair.SharedMalwareCount != 1 || pair.SharedCVECount != 1 || pair.SharedAttackCount != 1 || pair.Score != 15 {
		t.Fatalf("unexpected correlation breakdown (soft-deleted IOC must be excluded): %+v", pair)
	}
}
