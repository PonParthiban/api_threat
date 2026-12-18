package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"alienvault-collector/internal/models"
)

type fakeAnalyticsReader struct {
	seenDays  []int
	seenLimit []int
}

func (f *fakeAnalyticsReader) Ping(ctx context.Context) error { return nil }

func (f *fakeAnalyticsReader) PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error) {
	f.seenDays = append(f.seenDays, days)
	return []models.TimelinePoint{{Date: "2026-12", Count: 3}}, nil
}

func (f *fakeAnalyticsReader) IndicatorTypes(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return []models.CategoryCount{{Name: "IPv4", Count: 10}}, nil
}

func (f *fakeAnalyticsReader) TopMalwareFamilies(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return []models.CategoryCount{{Name: "Cobalt Strike", Count: 4}}, nil
}

func (f *fakeAnalyticsReader) TopCountries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return []models.CategoryCount{{Name: "India", Count: 5}}, nil
}

func (f *fakeAnalyticsReader) TopIndustries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return []models.CategoryCount{{Name: "Finance", Count: 6}}, nil
}

func (f *fakeAnalyticsReader) CVETrends(ctx context.Context, days, limit int) (models.CVETrendsReport, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return models.CVETrendsReport{
		TopCVEs:       []models.CategoryCount{{Name: "CVE-2026-142748", Count: 2}},
		CVSSAvailable: false,
	}, nil
}

func (f *fakeAnalyticsReader) AttackAnalytics(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return models.AttackAnalyticsReport{
		TopTechniques: []models.AttackTechniqueStat{{AttackID: "T1059", Tactic: "Execution", PulseCount: 3}},
	}, nil
}

func (f *fakeAnalyticsReader) IOCActivity(ctx context.Context, days, limit int) (models.IOCActivityReport, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return models.IOCActivityReport{NewlyObservedCount: 4, RecurringCount: 2, InactiveSoftDeleted: 1}, nil
}

func (f *fakeAnalyticsReader) ThreatCorrelation(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error) {
	f.seenDays = append(f.seenDays, days)
	f.seenLimit = append(f.seenLimit, limit)
	return models.ThreatCorrelationReport{Summary: models.CorrelationSignalSummary{TotalPairs: 1}}, nil
}

func TestClickHouseQueryService_WindowForwardingAndValidation(t *testing.T) {
	reader := &fakeAnalyticsReader{}
	svc := NewClickHouseQueryService(reader, time.Second)

	if _, err := svc.PulsesOverTime(context.Background(), 0); err != nil {
		t.Fatalf("expected days=0 (All time) to succeed, got %v", err)
	}
	if _, err := svc.IndicatorTypes(context.Background(), 7, 20); err != nil {
		t.Fatalf("expected IndicatorTypes(7, 20) to succeed, got %v", err)
	}
	if _, err := svc.TopMalwareFamilies(context.Background(), 30, 10); err != nil {
		t.Fatalf("expected TopMalwareFamilies(30, 10) to succeed, got %v", err)
	}
	if _, err := svc.TopCountries(context.Background(), 90, 10); err != nil {
		t.Fatalf("expected TopCountries(90, 10) to succeed, got %v", err)
	}
	if _, err := svc.TopIndustries(context.Background(), 0, 15); err != nil {
		t.Fatalf("expected TopIndustries(0, 15) to succeed, got %v", err)
	}
	if _, err := svc.CVETrends(context.Background(), 30, 10); err != nil {
		t.Fatalf("expected CVETrends(30, 10) to succeed, got %v", err)
	}
	if _, err := svc.AttackAnalytics(context.Background(), 7, 10); err != nil {
		t.Fatalf("expected AttackAnalytics(7, 10) to succeed, got %v", err)
	}
	if _, err := svc.IOCActivity(context.Background(), 90, 10); err != nil {
		t.Fatalf("expected IOCActivity(90, 10) to succeed, got %v", err)
	}
	if _, err := svc.ThreatCorrelation(context.Background(), 0, 5); err != nil {
		t.Fatalf("expected ThreatCorrelation(0, 5) to succeed, got %v", err)
	}

	wantDays := []int{0, 7, 30, 90, 0, 30, 7, 90, 0}
	if len(reader.seenDays) != len(wantDays) {
		t.Fatalf("unexpected seenDays: %v", reader.seenDays)
	}
	for i := range wantDays {
		if reader.seenDays[i] != wantDays[i] {
			t.Fatalf("call %d got days=%d, want %d", i, reader.seenDays[i], wantDays[i])
		}
	}

	if _, err := svc.PulsesOverTime(context.Background(), -1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for days=-1, got %v", err)
	}
	if _, err := svc.TopMalwareFamilies(context.Background(), -1, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for days=-1 on breakdown, got %v", err)
	}
	if _, err := svc.CVETrends(context.Background(), 30, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for limit=0 on CVETrends, got %v", err)
	}
	if _, err := svc.AttackAnalytics(context.Background(), -1, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for days=-1 on AttackAnalytics, got %v", err)
	}
	if _, err := svc.IOCActivity(context.Background(), 30, MaxAnalyticsTopLimit+1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for excessive limit on IOCActivity, got %v", err)
	}
	if _, err := svc.ThreatCorrelation(context.Background(), MaxAnalyticsDays+1, 5); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for excessive days on ThreatCorrelation, got %v", err)
	}

	var nilReaderSvc = NewClickHouseQueryService(nil, time.Second)
	if _, err := nilReaderSvc.ThreatCorrelation(context.Background(), 30, 10); !errors.Is(err, ErrAnalyticsUnavailable) {
		t.Fatalf("expected ErrAnalyticsUnavailable when reader is nil, got %v", err)
	}
}
