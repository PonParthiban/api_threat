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
	pulses, totalPulses, err := queryRepo.ListPulses(ctx, 20, 0)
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
	emptyPulses, _, err := queryRepo.ListPulses(ctx, 20, 1000)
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
