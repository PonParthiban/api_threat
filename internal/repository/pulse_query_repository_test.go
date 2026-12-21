package repository

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"alienvault-collector/internal/models"
)

func TestIntegration_PulseQueryRepository(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	writeRepo.SoftDeleteRemovedIndicators = true
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := queryRepo.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pOldID := "query-old-" + suffix
	pNewID := "query-new-" + suffix
	pNullID := "query-null-" + suffix
	cleanupTestPulse(t, pool, pOldID)
	cleanupTestPulse(t, pool, pNewID)
	cleanupTestPulse(t, pool, pNullID)

	sharedVal := "shared-" + suffix + ".invalid"

	// Insert oldest, newest, and NULL-modified pulses.
	if err := writeRepo.SavePulseWithIndicators(ctx, models.Pulse{
		ID:       pOldID,
		Name:     "Older Pulse",
		TLP:      "white",
		Created:  "2026-01-01T00:00:00Z",
		Modified: "2026-01-02T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 1, Indicator: sharedVal, Type: "domain", IsActive: 1, Created: "2026-01-01T00:00:00Z"},
		},
	}); err != nil {
		t.Fatalf("save old pulse: %v", err)
	}

	// Newest pulse starts with sharedVal and soft-del.invalid, then removes soft-del.invalid.
	newPulse := models.Pulse{
		ID:       pNewID,
		Name:     "Newest Pulse",
		TLP:      "red",
		Created:  "2026-01-01T00:00:00Z",
		Modified: "2026-01-05T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 10, Indicator: sharedVal, Type: "domain", IsActive: 1, Created: "2026-01-05T00:00:00Z"},
			{ID: 20, Indicator: "soft-del-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: "2026-01-05T00:00:00Z"},
			{ID: 30, Indicator: "extra-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: "2026-01-05T00:00:00Z"},
		},
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, newPulse); err != nil {
		t.Fatalf("save new pulse: %v", err)
	}
	newPulse.Modified = "2026-01-06T00:00:00Z"
	newPulse.Indicators = []models.Indicator{
		{ID: 10, Indicator: sharedVal, Type: "domain", IsActive: 1, Created: "2026-01-05T00:00:00Z"},
		{ID: 30, Indicator: "extra-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: "2026-01-05T00:00:00Z"},
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, newPulse); err != nil {
		t.Fatalf("update new pulse for soft delete: %v", err)
	}

	if err := writeRepo.SavePulseWithIndicators(ctx, models.Pulse{
		ID:       pNullID,
		Name:     "Null Modified Pulse",
		Created:  "2026-01-01T00:00:00Z",
		Modified: "",
	}); err != nil {
		t.Fatalf("save null-modified pulse: %v", err)
	}

	// 1. ListPulses orders newest modified first (NULLS LAST) and excludes soft-deleted indicators from count.
	pulses, totalPulses, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses failed: %v", err)
	}
	if totalPulses < 3 || len(pulses) < 3 {
		t.Fatalf("expected at least 3 pulses, got total=%d len=%d", totalPulses, len(pulses))
	}
	if pulses[0].ID != pNewID || pulses[0].IndicatorCount != 2 {
		t.Fatalf("expected newest pulse %q with 2 active indicators first, got %+v", pNewID, pulses[0])
	}
	if pulses[1].ID != pOldID {
		t.Fatalf("expected older pulse %q second, got %+v", pOldID, pulses[1])
	}

	// Empty offset returns non-nil empty slice.
	emptyPulses, _, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{}, 20, 1000)
	if err != nil {
		t.Fatalf("ListPulses offset failed: %v", err)
	}
	if emptyPulses == nil || len(emptyPulses) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", emptyPulses)
	}

	// 2. GetPulseByID returns pulse or ErrNotFound.
	gotNew, err := queryRepo.GetPulseByID(ctx, pNewID)
	if err != nil {
		t.Fatalf("GetPulseByID failed: %v", err)
	}
	if gotNew.IndicatorCount != 2 || gotNew.TLP != "red" {
		t.Fatalf("unexpected GetPulseByID result: %+v", gotNew)
	}
	if _, err := queryRepo.GetPulseByID(ctx, "does-not-exist-"+suffix); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing pulse, got %v", err)
	}

	// 3. ListPulseIndicators excludes soft-deleted indicator 20, paginates, and returns ErrNotFound on unknown pulse.
	indsPage1, totalInds, err := queryRepo.ListPulseIndicators(ctx, pNewID, 1, 0)
	if err != nil {
		t.Fatalf("ListPulseIndicators page 1 failed: %v", err)
	}
	if totalInds != 2 || len(indsPage1) != 1 || indsPage1[0].ID != 10 {
		t.Fatalf("unexpected page 1 indicators: total=%d rows=%+v", totalInds, indsPage1)
	}
	indsPage2, _, err := queryRepo.ListPulseIndicators(ctx, pNewID, 1, 1)
	if err != nil {
		t.Fatalf("ListPulseIndicators page 2 failed: %v", err)
	}
	if len(indsPage2) != 1 || indsPage2[0].ID != 30 {
		t.Fatalf("expected indicator 30 on page 2 (20 soft-deleted), got %+v", indsPage2)
	}
	if _, _, err := queryRepo.ListPulseIndicators(ctx, "does-not-exist-"+suffix, 20, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing pulse indicators, got %v", err)
	}

	// 4. FindPulsesByIndicatorValue: exact match, excludes soft-deleted, newest pulse first.
	matches, totalMatches, err := queryRepo.FindPulsesByIndicatorValue(ctx, sharedVal, 20, 0)
	if err != nil {
		t.Fatalf("FindPulsesByIndicatorValue failed: %v", err)
	}
	if totalMatches != 2 || len(matches) != 2 {
		t.Fatalf("expected 2 matches for %q, got total=%d rows=%+v", sharedVal, totalMatches, matches)
	}
	if matches[0].Pulse.ID != pNewID || matches[1].Pulse.ID != pOldID {
		t.Fatalf("expected matches ordered newest pulse first, got %+v", matches)
	}

	// Soft-deleted value must return empty non-nil slice.
	softMatches, softTotal, err := queryRepo.FindPulsesByIndicatorValue(ctx, "soft-del-"+suffix+".invalid", 20, 0)
	if err != nil {
		t.Fatalf("FindPulsesByIndicatorValue soft-deleted failed: %v", err)
	}
	if softTotal != 0 || softMatches == nil || len(softMatches) != 0 {
		t.Fatalf("expected 0 active matches for soft-deleted indicator, got total=%d rows=%#v", softTotal, softMatches)
	}

	// Partial substring must NOT match (exact match only).
	subMatches, subTotal, err := queryRepo.FindPulsesByIndicatorValue(ctx, "shared-"+suffix, 20, 0)
	if err != nil {
		t.Fatalf("FindPulsesByIndicatorValue substring failed: %v", err)
	}
	if subTotal != 0 || len(subMatches) != 0 {
		t.Fatalf("expected 0 matches for substring, got total=%d", subTotal)
	}
}

func TestIntegration_PulseQueryRepository_FiltersAndOptions(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	writeRepo.SoftDeleteRemovedIndicators = true
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	p1ID := "filter-p1-" + suffix
	p2ID := "filter-p2-" + suffix
	p3ID := "filter-p3-" + suffix
	cleanupTestPulse(t, pool, p1ID)
	cleanupTestPulse(t, pool, p2ID)
	cleanupTestPulse(t, pool, p3ID)

	// p1 has "Finance" (uppercase F), country "Germany", tag "XenoRAT", active IPv4 + soft-deleted URL.
	p1 := models.Pulse{
		ID:                p1ID,
		Name:              "Finance Pulse 1",
		Created:           "2026-01-01T00:00:00Z",
		Modified:          "2026-02-01T10:00:00Z",
		Tags:              []string{"XenoRAT", "phishing"},
		TargetedCountries: []string{"Germany"},
		Industries:        []string{"Finance"},
		MalwareFamilies:   []string{"XenoRAT"},
		AttackIDs:         []string{"T1566"},
		Adversary:         "TA505",
		Indicators: []models.Indicator{
			{ID: 1, Indicator: "192.0.2.1", Type: "IPv4", IsActive: 1, Created: "2026-02-01T00:00:00Z"},
			{ID: 2, Indicator: "https://old.invalid", Type: "URL", IsActive: 1, Created: "2026-02-01T00:00:00Z"},
		},
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, p1); err != nil {
		t.Fatalf("save p1: %v", err)
	}
	// Soft-delete the URL indicator on p1.
	p1.Modified = "2026-02-01T12:00:00Z"
	p1.Indicators = p1.Indicators[:1]
	if err := writeRepo.SavePulseWithIndicators(ctx, p1); err != nil {
		t.Fatalf("soft-delete URL on p1: %v", err)
	}

	// p2 has lowercase "finance" and "germany" and active Domain indicator.
	p2 := models.Pulse{
		ID:                p2ID,
		Name:              "Finance Pulse 2",
		Created:           "2026-01-01T00:00:00Z",
		Modified:          "2026-02-10T10:00:00Z",
		Tags:              []string{"xenorat"},
		TargetedCountries: []string{"germany", "France"},
		Industries:        []string{"finance"},
		Indicators: []models.Indicator{
			{ID: 3, Indicator: "c2.invalid", Type: "domain", IsActive: 1, Created: "2026-02-10T00:00:00Z"},
		},
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, p2); err != nil {
		t.Fatalf("save p2: %v", err)
	}

	// p3 has "Government", "Austria", no XenoRAT.
	p3 := models.Pulse{
		ID:                p3ID,
		Name:              "Gov Pulse 3",
		Created:           "2026-01-01T00:00:00Z",
		Modified:          "2026-02-20T10:00:00Z",
		Tags:              []string{"espionage"},
		TargetedCountries: []string{"Austria"},
		Industries:        []string{"Government"},
		Indicators: []models.Indicator{
			{ID: 4, Indicator: "198.51.100.2", Type: "IPv4", IsActive: 1, Created: "2026-02-20T00:00:00Z"},
		},
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, p3); err != nil {
		t.Fatalf("save p3: %v", err)
	}

	// Case-insensitive industry filter ("FINANCE" matches both "Finance" in p1 and "finance" in p2).
	rows, total, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{Industry: "FINANCE"}, 1, 0)
	if err != nil {
		t.Fatalf("ListPulses industry=FINANCE failed: %v", err)
	}
	if total != 2 || len(rows) != 1 || rows[0].ID != p2ID {
		t.Fatalf("expected total=2 and newest p2 on page 1, got total=%d rows=%+v", total, rows)
	}

	// Combined AND filters: tag=XENORAT + country=GERMANY + indicator_type=ipv4 + modified range -> only p1.
	from := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 5, 23, 59, 59, 0, time.UTC)
	rowsCombined, totalCombined, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{
		Tag:           "XENORAT",
		Country:       "GERMANY",
		IndicatorType: "ipv4",
		ModifiedFrom:  &from,
		ModifiedTo:    &to,
	}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses combined failed: %v", err)
	}
	if totalCombined != 1 || len(rowsCombined) != 1 || rowsCombined[0].ID != p1ID {
		t.Fatalf("expected only p1 on combined AND filter, got total=%d rows=%+v", totalCombined, rowsCombined)
	}
	if rowsCombined[0].Adversary != "TA505" || len(rowsCombined[0].Tags) != 2 || len(rowsCombined[0].AttackIDs) != 1 {
		t.Fatalf("expected metadata fields populated on PulseRecord, got %+v", rowsCombined[0])
	}

	// Soft-deleted URL indicator must NOT match indicator_type=URL filter.
	urlRows, urlTotal, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{IndicatorType: "url"}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses indicator_type=url failed: %v", err)
	}
	if urlTotal != 0 || len(urlRows) != 0 {
		t.Fatalf("expected 0 pulses for soft-deleted indicator type URL, got total=%d", urlTotal)
	}

	// Filter options: "Finance" and "finance" must merge into one "finance" option with count=2,
	// and soft-deleted "URL" must not appear.
	opts, err := queryRepo.GetPulseFilterOptions(ctx)
	if err != nil {
		t.Fatalf("GetPulseFilterOptions failed: %v", err)
	}
	findCount := func(list []models.FilterOption, val string) (int, bool) {
		for _, opt := range list {
			if opt.Value == val {
				return opt.Count, true
			}
		}
		return 0, false
	}
	if cnt, ok := findCount(opts.Industries, "finance"); !ok || cnt != 2 {
		t.Fatalf("expected single lowercase 'finance' option with count 2, got %+v", opts.Industries)
	}
	if _, ok := findCount(opts.Industries, "Finance"); ok {
		t.Fatalf("did not expect duplicate mixed-case 'Finance' option, got %+v", opts.Industries)
	}
	if cnt, ok := findCount(opts.Countries, "germany"); !ok || cnt != 2 {
		t.Fatalf("expected 'germany' count=2, got %+v", opts.Countries)
	}
	if cnt, ok := findCount(opts.Tags, "xenorat"); !ok || cnt != 2 {
		t.Fatalf("expected 'xenorat' count=2, got %+v", opts.Tags)
	}
	if _, ok := findCount(opts.IndicatorTypes, "url"); ok {
		t.Fatalf("soft-deleted indicator type 'url' must not appear in filter options: %+v", opts.IndicatorTypes)
	}
	if cnt, ok := findCount(opts.IndicatorTypes, "ipv4"); !ok || cnt != 2 {
		t.Fatalf("expected 'ipv4' count=2, got %+v", opts.IndicatorTypes)
	}
}

func TestIntegration_PulseQueryRepository_KeywordSearch(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pNameID := "search-name-" + suffix
	pDescID := "search-desc-" + suffix
	pOtherID := "search-other-" + suffix
	cleanupTestPulse(t, pool, pNameID)
	cleanupTestPulse(t, pool, pDescID)
	cleanupTestPulse(t, pool, pOtherID)

	for _, pulse := range []models.Pulse{
		{
			ID:          pNameID,
			Name:        "CobaltStrike Campaign 100% Confirmed",
			Description: "Targeted spear-phishing activity.",
			Modified:    "2026-03-01T10:00:00Z",
			Tags:        []string{"redteam"},
		},
		{
			ID:          pDescID,
			Name:        "Monthly Threat Report",
			Description: "Observed cObAlTsTrIkE beacon C2 infrastructure.",
			Modified:    "2026-03-02T10:00:00Z",
			Tags:        []string{"apt"},
		},
		{
			ID:          pOtherID,
			Name:        "Unrelated Telemetry 100",
			Description: "Benign scanner noise only.",
			Modified:    "2026-03-03T10:00:00Z",
			Tags:        []string{"apt"},
		},
	} {
		if err := writeRepo.SavePulseWithIndicators(ctx, pulse); err != nil {
			t.Fatalf("seed pulse %s failed: %v", pulse.ID, err)
		}
	}

	// Matches both Name (pNameID) and Description (pDescID) case-insensitively.
	rows, total, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{Search: "cobaltstrike"}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses keyword search failed: %v", err)
	}
	if total != 2 || len(rows) != 2 || rows[0].ID != pDescID || rows[1].ID != pNameID {
		t.Fatalf("expected newest pDescID then pNameID (total=2), got total=%d rows=%+v", total, rows)
	}

	// Literal % character in search query must not act as wildcard matching "100".
	pctRows, pctTotal, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{Search: "100%"}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses escaped %% search failed: %v", err)
	}
	if pctTotal != 1 || len(pctRows) != 1 || pctRows[0].ID != pNameID {
		t.Fatalf("expected only pNameID for literal '100%%', got total=%d rows=%+v", pctTotal, pctRows)
	}

	// Combine Search + Tag with AND.
	combRows, combTotal, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{Search: "cobaltstrike", Tag: "APT"}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses keyword + tag failed: %v", err)
	}
	if combTotal != 1 || len(combRows) != 1 || combRows[0].ID != pDescID {
		t.Fatalf("expected only pDescID for Search+Tag, got total=%d rows=%+v", combTotal, combRows)
	}
}

func TestIntegration_SeveritySQLConsistencyAndNewFiltersAndRelatedPulses(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pUnk := "enh-unk-" + suffix
	pRedOnly := "enh-red-unk-" + suffix
	pLow := "enh-low-" + suffix
	pLowRedTLP := "enh-low-red-" + suffix
	pMed := "enh-med-" + suffix
	pHigh := "enh-high-" + suffix
	pCrit := "enh-crit-" + suffix
	pSib := "enh-sib-" + suffix
	pSoftDelOnly := "enh-sdel-" + suffix
	for _, id := range []string{pUnk, pRedOnly, pLow, pLowRedTLP, pMed, pHigh, pCrit, pSib, pSoftDelOnly} {
		cleanupTestPulse(t, pool, id)
	}

	// Seed pulses across all 5 severity classes + TLP-invariance pairs + overlap test pulses.
	seeds := []models.Pulse{
		{
			ID:         pUnk,
			Name:       "General feed note",
			AuthorName: "SensorA",
			TLP:        "white",
			Modified:   "2026-04-01T10:00:00Z",
		},
		{
			ID:         pRedOnly,
			Name:       "Restricted sharing note with no threat signals",
			AuthorName: "SensorA",
			TLP:        "red",
			Modified:   "2026-04-01T11:00:00Z",
		},
		{
			ID:         pLow,
			Name:       "Routine scan note",
			AuthorName: "SensorA",
			TLP:        "white",
			AttackIDs:  []string{"T1082"},
			Modified:   "2026-04-02T10:00:00Z",
		},
		{
			ID:         pLowRedTLP,
			Name:       "Routine scan note",
			AuthorName: "SensorA",
			TLP:        "red",
			AttackIDs:  []string{"T1082"},
			Modified:   "2026-04-02T11:00:00Z",
		},
		{
			ID:              pMed,
			Name:            "Trojan analysis",
			AuthorName:      "AnalystOne",
			TLP:             "white",
			MalwareFamilies: []string{"RedLine"},
			AttackIDs:       []string{"T1059"},
			Modified:        "2026-04-03T10:00:00Z",
		},
		{
			ID:              pHigh,
			Name:            "Ransomware alert",
			AuthorName:      "AnalystOne",
			TLP:             "amber+strict",
			MalwareFamilies: []string{"LockBit"},
			AttackIDs:       []string{"T1486"},
			Modified:        "2026-04-04T10:00:00Z",
		},
		{
			ID:              pCrit,
			Name:            "Zero-day worm campaign CVE-2026-142748",
			AuthorName:      "ThreatTeam",
			TLP:             "red",
			Adversary:       "GroupX",
			Tags:            []string{"cve-2026-142748", "worm"},
			MalwareFamilies: []string{"Cobalt Strike", "Mimikatz", "ShadowPad"},
			AttackIDs: []string{
				"T1001", "T1003", "T1005", "T1018", "T1021",
				"T1027", "T1033", "T1046", "T1047", "T1053",
				"T1059", "T1070", "T1071", "T1082", "T1105",
			},
			Modified: "2026-04-05T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 8101, Indicator: "203.0.113.55", Type: "IPv4", IsActive: 1, Created: "2026-04-05T10:00:00Z"},
				{ID: 8102, Indicator: "CVE-2026-142748", Type: "CVE", IsActive: 1, Created: "2026-04-05T10:00:00Z"},
				{ID: 8103, Indicator: "removed.only.invalid", Type: "domain", IsActive: 1, Created: "2026-04-05T10:00:00Z"},
			},
		},
		{
			ID:              pSib,
			Name:            "Follow-up telemetry on shared infrastructure",
			AuthorName:      "ThreatTeam",
			TLP:             "amber",
			Tags:            []string{"CVE-2026-142748"},
			MalwareFamilies: []string{"cobalt strike"},
			AttackIDs:       []string{"t1059"},
			Modified:        "2026-04-06T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 8201, Indicator: "203.0.113.55", Type: "IPv4", IsActive: 1, Created: "2026-04-06T10:00:00Z"},
			},
		},
		{
			ID:       pSoftDelOnly,
			Name:     "Soft deleted overlap only",
			TLP:      "white",
			Modified: "2026-04-07T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 8301, Indicator: "removed.only.invalid", Type: "domain", IsActive: 1, Created: "2026-04-07T10:00:00Z"},
			},
		},
	}

	for _, pulse := range seeds {
		if err := writeRepo.SavePulseWithIndicators(ctx, pulse); err != nil {
			t.Fatalf("seed pulse %s failed: %v", pulse.ID, err)
		}
	}
	// Soft-delete indicator 8103 on pCrit so pSoftDelOnly shares NO active IOCs.
	if _, err := pool.Exec(ctx, `UPDATE public.indicators SET removed_at = NOW() WHERE pulse_id = $1 AND id = 8103`, pCrit); err != nil {
		t.Fatalf("soft-delete indicator failed: %v", err)
	}

	// Verify malware, CVE, ATT&CK, author filters and option counts (without removed Severity field).
	rows, total, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{
		Malware:  "COBALT STRIKE",
		CVE:      "cve-2026-142748",
		AttackID: "t1059",
		Author:   "threatteam",
	}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses combined new filters failed: %v", err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("expected pCrit and pSib (2 rows), got total=%d rows=%+v", total, rows)
	}

	opts, err := queryRepo.GetPulseFilterOptions(ctx)
	if err != nil {
		t.Fatalf("GetPulseFilterOptions failed: %v", err)
	}
	if len(opts.MalwareFamilies) == 0 || len(opts.CVEs) == 0 || len(opts.AttackIDs) == 0 || len(opts.Authors) == 0 {
		t.Fatalf("expected populated filter option slices, got %+v", opts)
	}

	// Verify Related Pulses excludes self, excludes soft-deleted IOC overlap, and explains exact shared signals.
	related, err := queryRepo.FindRelatedPulses(ctx, pCrit, 5)
	if err != nil {
		t.Fatalf("FindRelatedPulses failed: %v", err)
	}
	var sibMatch *models.RelatedPulseMatch
	for i := range related {
		if related[i].Pulse.ID == pCrit {
			t.Fatalf("FindRelatedPulses must exclude queried pulse %s itself", pCrit)
		}
		if related[i].Pulse.ID == pSoftDelOnly {
			t.Fatalf("FindRelatedPulses must ignore soft-deleted IOC overlap (%s)", pSoftDelOnly)
		}
		if related[i].Pulse.ID == pSib {
			sibMatch = &related[i]
		}
	}
	if sibMatch == nil {
		t.Fatalf("expected pSib in related pulses for pCrit, got %+v", related)
	}
	if sibMatch.SharedIOCCount != 1 || len(sibMatch.SharedMalware) != 1 || len(sibMatch.SharedCVEs) != 1 || len(sibMatch.SharedAttackIDs) != 1 || len(sibMatch.Reasons) < 4 {
		t.Fatalf("expected detailed shared IOC/malware/CVE/ATT&CK reasons on pSib match, got %+v", sibMatch)
	}
}

func TestIntegration_IndicatorSummaryAndPulseTimeline(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	p1 := "enh3-tl1-" + suffix
	p2 := "enh3-tl2-" + suffix
	pNull := "enh3-null-" + suffix
	for _, id := range []string{p1, p2, pNull} {
		cleanupTestPulse(t, pool, id)
	}

	iocShared := "timeline-shared-" + suffix + ".invalid"
	if err := writeRepo.SavePulseWithIndicators(ctx, models.Pulse{
		ID:       p1,
		Name:     "Timeline One",
		TLP:      "white",
		Created:  "2026-03-01T08:00:00Z",
		Modified: "2026-03-10T12:00:00Z",
		Indicators: []models.Indicator{
			{ID: 9101, Indicator: iocShared, Type: "domain", IsActive: 1, Created: "2026-03-02T10:00:00Z"},
			{ID: 9102, Indicator: "later-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: "2026-03-05T15:00:00Z"},
			{ID: 9103, Indicator: "no-ts-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: ""},
			{ID: 9104, Indicator: "soft-del-" + suffix + ".invalid", Type: "domain", IsActive: 1, Created: "2026-03-08T00:00:00Z"},
		},
	}); err != nil {
		t.Fatalf("save p1: %v", err)
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, models.Pulse{
		ID:       p2,
		Name:     "Timeline Two",
		TLP:      "green",
		Created:  "2026-03-12T00:00:00Z",
		Modified: "2026-03-14T00:00:00Z",
		Indicators: []models.Indicator{
			{ID: 9201, Indicator: iocShared, Type: "domain", IsActive: 1, Created: "2026-03-12T09:00:00Z"},
		},
	}); err != nil {
		t.Fatalf("save p2: %v", err)
	}
	if err := writeRepo.SavePulseWithIndicators(ctx, models.Pulse{
		ID:   pNull,
		Name: "Pulse Without Timestamps",
		TLP:  "white",
	}); err != nil {
		t.Fatalf("save pNull: %v", err)
	}

	// Soft-delete 9104 so it never appears in active timeline stats.
	if _, err := pool.Exec(ctx, `UPDATE public.indicators SET removed_at = NOW() WHERE pulse_id = $1 AND id = 9104`, p1); err != nil {
		t.Fatalf("soft-delete 9104 failed: %v", err)
	}

	// 1. Cross-pulse IOC summary captures exact first_seen, last_seen, and distinct pulse count.
	sum, err := queryRepo.GetIndicatorSummary(ctx, iocShared)
	if err != nil {
		t.Fatalf("GetIndicatorSummary failed: %v", err)
	}
	if sum.DistinctPulses != 2 || sum.TimestampSource != "indicator" || sum.FirstSeen == nil || sum.LastSeen == nil {
		t.Fatalf("unexpected indicator summary: %+v", sum)
	}
	if !sum.FirstSeen.UTC().Equal(time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)) || !sum.LastSeen.UTC().Equal(time.Date(2026, 3, 12, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected first/last seen range: first=%v last=%v", sum.FirstSeen, sum.LastSeen)
	}

	// 2. Pulse timeline sorts events chronologically, excludes soft-deleted IOC, and reports missing indicator timestamps.
	tl, err := queryRepo.GetPulseTimeline(ctx, p1)
	if err != nil {
		t.Fatalf("GetPulseTimeline(p1) failed: %v", err)
	}
	if tl.TotalActiveIndicators != 3 || tl.IndicatorsWithTimestamp != 2 || tl.IndicatorsMissingTimestamp != 1 {
		t.Fatalf("unexpected timeline indicator counts (3 total, 2 timestamped, 1 missing): %+v", tl)
	}
	if len(tl.Events) != 4 {
		t.Fatalf("expected 4 chronological events (created, 03-02, 03-05, modified), got %d: %+v", len(tl.Events), tl.Events)
	}
	for i := 1; i < len(tl.Events); i++ {
		if tl.Events[i].Timestamp.Before(*tl.Events[i-1].Timestamp) {
			t.Fatalf("timeline events not sorted chronologically: %+v", tl.Events)
		}
	}

	// 3. Missing pulse timestamps must NEVER be fabricated.
	tlNull, err := queryRepo.GetPulseTimeline(ctx, pNull)
	if err != nil {
		t.Fatalf("GetPulseTimeline(pNull) failed: %v", err)
	}
	if tlNull.PulseCreated != nil || tlNull.PulseModified != nil || len(tlNull.Events) != 0 || len(tlNull.MissingTimestamps) != 2 {
		t.Fatalf("expected empty events and 2 missing timestamp notes for pNull, got %+v", tlNull)
	}
	if _, err := queryRepo.GetPulseTimeline(ctx, "does-not-exist-"+suffix); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown pulse timeline, got %v", err)
	}
}

func TestIntegration_CombinedIndustryAndIndicatorTypeFilter(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pMatch := "combo-match-" + suffix
	pWrongInd := "combo-wrongind-" + suffix
	pWrongType := "combo-wrongtype-" + suffix
	pSoftDeletedType := "combo-softdel-" + suffix
	for _, id := range []string{pMatch, pWrongInd, pWrongType, pSoftDeletedType} {
		cleanupTestPulse(t, pool, id)
	}

	seeds := []models.Pulse{
		{
			ID:         pMatch,
			Name:       "Finance + IPv4 Match",
			Industries: []string{"Finance"},
			Modified:   "2026-05-01T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9501, Indicator: "198.51.100.10", Type: "IPv4", IsActive: 1, Created: "2026-05-01T10:00:00Z"},
			},
		},
		{
			ID:         pWrongInd,
			Name:       "Healthcare + IPv4 Only",
			Industries: []string{"Healthcare"},
			Modified:   "2026-05-02T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9502, Indicator: "198.51.100.11", Type: "IPv4", IsActive: 1, Created: "2026-05-02T10:00:00Z"},
			},
		},
		{
			ID:         pWrongType,
			Name:       "Finance + domain Only",
			Industries: []string{"Finance"},
			Modified:   "2026-05-03T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9503, Indicator: "finance-only.invalid", Type: "domain", IsActive: 1, Created: "2026-05-03T10:00:00Z"},
			},
		},
		{
			ID:         pSoftDeletedType,
			Name:       "Finance + Soft-Deleted IPv4",
			Industries: []string{"Finance"},
			Modified:   "2026-05-04T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9504, Indicator: "198.51.100.12", Type: "IPv4", IsActive: 1, Created: "2026-05-04T10:00:00Z"},
			},
		},
	}
	for _, pulse := range seeds {
		if err := writeRepo.SavePulseWithIndicators(ctx, pulse); err != nil {
			t.Fatalf("seed pulse %s failed: %v", pulse.ID, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE public.indicators SET removed_at = NOW() WHERE pulse_id = $1 AND id = 9504`, pSoftDeletedType); err != nil {
		t.Fatalf("soft-delete indicator failed: %v", err)
	}

	rows, total, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{
		Industry:      "FINANCE",
		IndicatorType: "ipv4",
	}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses(Finance + ipv4) failed: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != pMatch {
		t.Fatalf("expected strictly %s matching Finance AND active IPv4, got total=%d rows=%+v", pMatch, total, rows)
	}
}

func TestIntegration_PulseQueryRepository_SearchCombinedWithThreeFilters(t *testing.T) {
	pool := openTestPool(t)
	writeRepo := NewPulseRepository(pool)
	queryRepo := NewPulseQueryRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pMatch := "comb4-match-" + suffix
	pWrongCountry := "comb4-country-" + suffix
	pWrongIndustry := "comb4-industry-" + suffix
	pWrongType := "comb4-type-" + suffix
	pWrongSearch := "comb4-search-" + suffix
	for _, id := range []string{pMatch, pWrongCountry, pWrongIndustry, pWrongType, pWrongSearch} {
		cleanupTestPulse(t, pool, id)
	}

	seeds := []models.Pulse{
		{
			ID:                pMatch,
			Name:              "Combined Four Filter Campaign",
			Description:       "Aadhar telemetry exfiltration campaign",
			TargetedCountries: []string{"India"},
			Industries:        []string{"Finance", "Government"},
			Tags:              []string{"banking trojan"},
			Modified:          "2026-06-01T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9601, Indicator: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Type: "FileHash-SHA1", IsActive: 1, Created: "2026-06-01T10:00:00Z"},
			},
		},
		{
			ID:                pWrongCountry,
			Name:              "Wrong Country Campaign",
			Description:       "Aadhar reference in another region",
			TargetedCountries: []string{"American Samoa"},
			Industries:        []string{"Finance"},
			Modified:          "2026-06-02T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9602, Indicator: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Type: "FileHash-SHA1", IsActive: 1, Created: "2026-06-02T10:00:00Z"},
			},
		},
		{
			ID:                pWrongIndustry,
			Name:              "Wrong Industry Campaign",
			Description:       "Aadhar reference in business services",
			TargetedCountries: []string{"India"},
			Industries:        []string{"Business Services"},
			Modified:          "2026-06-03T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9603, Indicator: "cccccccccccccccccccccccccccccccccccccccc", Type: "FileHash-SHA1", IsActive: 1, Created: "2026-06-03T10:00:00Z"},
			},
		},
		{
			ID:                pWrongType,
			Name:              "Wrong Indicator Type Campaign",
			Description:       "Aadhar reference without SHA1",
			TargetedCountries: []string{"India"},
			Industries:        []string{"Finance"},
			Modified:          "2026-06-04T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9604, Indicator: "no-sha1.invalid", Type: "domain", IsActive: 1, Created: "2026-06-04T10:00:00Z"},
			},
		},
		{
			ID:                pWrongSearch,
			Name:              "Unrelated Telemetry",
			Description:       "No matching keyword here",
			TargetedCountries: []string{"India"},
			Industries:        []string{"Finance"},
			Modified:          "2026-06-05T10:00:00Z",
			Indicators: []models.Indicator{
				{ID: 9605, Indicator: "dddddddddddddddddddddddddddddddddddddddd", Type: "FileHash-SHA1", IsActive: 1, Created: "2026-06-05T10:00:00Z"},
			},
		},
	}
	for _, pulse := range seeds {
		if err := writeRepo.SavePulseWithIndicators(ctx, pulse); err != nil {
			t.Fatalf("seed pulse %s failed: %v", pulse.ID, err)
		}
	}

	// Search text combined with country + industry + indicator_type (AND) returns strictly pMatch.
	rows, total, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{
		Search:        "aadhar",
		Country:       "india",
		Industry:      "finance",
		IndicatorType: "filehash-sha1",
	}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses(q + country + industry + indicator_type) failed: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != pMatch {
		t.Fatalf("expected strictly %s on 4-filter AND query, got total=%d rows=%+v", pMatch, total, rows)
	}

	// Disjoint combination across all 4 filters returns 0 cleanly.
	zeroRows, zeroTotal, err := queryRepo.ListPulses(ctx, models.PulseFilterParams{
		Search:        "aadhar",
		Country:       "american samoa",
		Industry:      "business services",
		IndicatorType: "filehash-sha1",
	}, 20, 0)
	if err != nil {
		t.Fatalf("ListPulses(disjoint 4 filters) failed: %v", err)
	}
	if zeroTotal != 0 || len(zeroRows) != 0 {
		t.Fatalf("expected 0 results for disjoint 4-filter query, got total=%d rows=%+v", zeroTotal, zeroRows)
	}
}
