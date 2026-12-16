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
