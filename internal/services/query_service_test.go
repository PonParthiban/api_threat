package services

import (
	"context"
	"testing"
	"time"

	"alienvault-collector/internal/models"
)

type fakePulseRepoForService struct {
	pulse   models.PulseRecord
	summary models.IndicatorLookupSummary
	tl      models.PulseTimelineResponse
}

func (f *fakePulseRepoForService) Ping(context.Context) error { return nil }
func (f *fakePulseRepoForService) ListPulses(context.Context, models.PulseFilterParams, int, int) ([]models.PulseRecord, int, error) {
	return []models.PulseRecord{}, 0, nil
}
func (f *fakePulseRepoForService) GetPulseByID(ctx context.Context, id string) (models.PulseRecord, error) {
	rec := f.pulse
	rec.ID = id
	return rec, nil
}
func (f *fakePulseRepoForService) GetPulseFilterOptions(context.Context) (models.PulseFilterOptions, error) {
	return models.PulseFilterOptions{}, nil
}
func (f *fakePulseRepoForService) ListPulseIndicators(context.Context, string, int, int) ([]models.IndicatorRecord, int, error) {
	return []models.IndicatorRecord{}, 0, nil
}
func (f *fakePulseRepoForService) FindPulsesByIndicatorValue(context.Context, string, int, int) ([]models.IndicatorPulseMatch, int, error) {
	return []models.IndicatorPulseMatch{{Indicator: models.IndicatorRecord{ID: 1, Indicator: "192.0.2.1", Type: "IPv4"}}}, 1, nil
}
func (f *fakePulseRepoForService) GetIndicatorSummary(context.Context, string) (models.IndicatorLookupSummary, error) {
	return f.summary, nil
}
func (f *fakePulseRepoForService) GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error) {
	tl := f.tl
	tl.PulseID = pulseID
	return tl, nil
}
func (f *fakePulseRepoForService) FindRelatedPulses(context.Context, string, int) ([]models.RelatedPulseMatch, error) {
	return []models.RelatedPulseMatch{}, nil
}

func TestPulseQueryService_EnrichesAttackDetailsTimelineAndSummary(t *testing.T) {
	ts := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	repo := &fakePulseRepoForService{
		pulse: models.PulseRecord{
			Name:      "APT Campaign",
			AttackIDs: []string{"T1059.001", "T9999"},
		},
		summary: models.IndicatorLookupSummary{
			FirstSeen:       &ts,
			LastSeen:        &ts,
			TimestampSource: "indicator",
			DistinctPulses:  2,
			ObservedTypes:   []string{"IPv4"},
		},
		tl: models.PulseTimelineResponse{},
	}
	svc := NewPulseQueryService(repo, time.Second)

	pulse, err := svc.GetPulse(context.Background(), "p1")
	if err != nil {
		t.Fatalf("GetPulse failed: %v", err)
	}
	if len(pulse.AttackDetails) != 2 || !pulse.AttackDetails[0].Mapped || pulse.AttackDetails[1].Mapped {
		t.Fatalf("expected enriched mapped + unmapped AttackDetails, got %+v", pulse.AttackDetails)
	}

	lookup, err := svc.LookupIndicator(context.Background(), "192.0.2.1", 20, 0)
	if err != nil || lookup.DistinctPulses != 2 || lookup.TimestampSource != "indicator" || lookup.FirstSeen == nil {
		t.Fatalf("unexpected lookup metadata propagation: %+v (err=%v)", lookup, err)
	}

	tl, err := svc.GetPulseTimeline(context.Background(), "p1")
	if err != nil || tl.Events == nil || tl.MissingTimestamps == nil {
		t.Fatalf("expected non-nil empty slices on timeline: %+v (err=%v)", tl, err)
	}
}
