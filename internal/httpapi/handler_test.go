package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
)

type fakeQueryService struct {
	healthErr           error
	listPulsesFn        func(ctx context.Context, filters models.PulseFilterParams, limit, offset int) (models.PaginatedPulses, error)
	getPulseFn          func(ctx context.Context, id string) (models.PulseRecord, error)
	filterOptionsFn     func(ctx context.Context) (models.PulseFilterOptions, error)
	listIndicatorsFn    func(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error)
	lookupIndicatorFn   func(ctx context.Context, value string, limit, offset int) (models.IndicatorLookupResponse, error)
	pulseTimelineFn     func(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error)
	relatedPulsesFn     func(ctx context.Context, pulseID string, limit int) (models.RelatedPulsesResponse, error)
	capturedLimitOffset [2]int
	capturedFilters     models.PulseFilterParams
	capturedLookupValue string
}

func (f *fakeQueryService) HealthCheck(ctx context.Context) error {
	return f.healthErr
}

func (f *fakeQueryService) ListPulses(ctx context.Context, filters models.PulseFilterParams, limit, offset int) (models.PaginatedPulses, error) {
	f.capturedLimitOffset = [2]int{limit, offset}
	f.capturedFilters = filters
	if f.listPulsesFn != nil {
		return f.listPulsesFn(ctx, filters, limit, offset)
	}
	return models.PaginatedPulses{Results: []models.PulseRecord{}, Total: 0, Limit: limit, Offset: offset}, nil
}

func (f *fakeQueryService) GetPulseFilterOptions(ctx context.Context) (models.PulseFilterOptions, error) {
	if f.filterOptionsFn != nil {
		return f.filterOptionsFn(ctx)
	}
	return models.PulseFilterOptions{
		Tags:           []models.FilterOption{},
		Countries:      []models.FilterOption{},
		Industries:     []models.FilterOption{},
		IndicatorTypes: []models.FilterOption{},
	}, nil
}

func (f *fakeQueryService) GetPulse(ctx context.Context, id string) (models.PulseRecord, error) {
	if f.getPulseFn != nil {
		return f.getPulseFn(ctx, id)
	}
	return models.PulseRecord{}, repository.ErrNotFound
}

func (f *fakeQueryService) ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
	f.capturedLimitOffset = [2]int{limit, offset}
	if f.listIndicatorsFn != nil {
		return f.listIndicatorsFn(ctx, pulseID, limit, offset)
	}
	return models.PaginatedIndicators{}, repository.ErrNotFound
}

func (f *fakeQueryService) LookupIndicator(ctx context.Context, value string, limit, offset int) (models.IndicatorLookupResponse, error) {
	f.capturedLookupValue = value
	f.capturedLimitOffset = [2]int{limit, offset}
	if f.lookupIndicatorFn != nil {
		return f.lookupIndicatorFn(ctx, value, limit, offset)
	}
	return models.IndicatorLookupResponse{Value: value, Results: []models.IndicatorPulseMatch{}, Total: 0, Limit: limit, Offset: offset}, nil
}

func (f *fakeQueryService) GetRelatedPulses(ctx context.Context, pulseID string, limit int) (models.RelatedPulsesResponse, error) {
	if f.relatedPulsesFn != nil {
		return f.relatedPulsesFn(ctx, pulseID, limit)
	}
	return models.RelatedPulsesResponse{PulseID: pulseID, Results: []models.RelatedPulseMatch{}, Limit: limit}, nil
}

func (f *fakeQueryService) GetPulseTimeline(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error) {
	if f.pulseTimelineFn != nil {
		return f.pulseTimelineFn(ctx, pulseID)
	}
	return models.PulseTimelineResponse{
		PulseID:           pulseID,
		MissingTimestamps: []string{},
		Events:            []models.PulseTimelineEvent{},
	}, nil
}

func TestHandler_Health(t *testing.T) {
	svc := &fakeQueryService{}
	router := NewRouter(svc)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected health body: %s", rec.Body.String())
	}

	// Unreachable database must return 503 and hide raw DB error details.
	svc.healthErr = errors.New(`pq: password authentication failed for user "secret_user"`)
	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when DB unreachable, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), "secret_user") || strings.Contains(rec2.Body.String(), "password") {
		t.Fatalf("health response leaked DB error details: %s", rec2.Body.String())
	}
}

func TestHandler_ListPulses_PaginationAndEmptySlice(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	svc := &fakeQueryService{
		listPulsesFn: func(ctx context.Context, filters models.PulseFilterParams, limit, offset int) (models.PaginatedPulses, error) {
			return models.PaginatedPulses{
				Results: []models.PulseRecord{
					{ID: "p1", Name: "Pulse 1", Modified: &now, IndicatorCount: 3},
				},
				Total:  1,
				Limit:  limit,
				Offset: offset,
			}, nil
		},
	}
	router := NewRouter(svc)

	// Default limit=20, offset=0.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pulses", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if svc.capturedLimitOffset != [2]int{20, 0} {
		t.Fatalf("expected default (20, 0), got %v", svc.capturedLimitOffset)
	}

	var decoded models.PaginatedPulses
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if decoded.Total != 1 || decoded.Limit != 20 || decoded.Offset != 0 || len(decoded.Results) != 1 {
		t.Fatalf("unexpected decoded response: %+v", decoded)
	}

	// Empty results serialize as [] and not null.
	svc.listPulsesFn = nil
	reqEmpty := httptest.NewRequest(http.MethodGet, "/api/v1/pulses?limit=5&offset=10", nil)
	recEmpty := httptest.NewRecorder()
	router.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("expected 200 on empty page, got %d", recEmpty.Code)
	}
	if !strings.Contains(recEmpty.Body.String(), `"results":[]`) {
		t.Fatalf("expected empty results as [], got %s", recEmpty.Body.String())
	}
}

func TestHandler_ValidationAndErrors(t *testing.T) {
	svc := &fakeQueryService{}
	router := NewRouter(svc)

	badURLs := []string{
		"/api/v1/pulses?limit=0",
		"/api/v1/pulses?limit=101",
		"/api/v1/pulses?limit=abc",
		"/api/v1/pulses?offset=-1",
		"/api/v1/pulses?offset=xyz",
		"/api/v1/pulses?unknown=1",
		"/api/v1/pulses?modified_from=not-a-date",
		"/api/v1/pulses?modified_to=2026-99-99",
		"/api/v1/pulses?modified_from=2026-02-10&modified_to=2026-02-01",
		"/api/v1/pulses?tag=a&tag=b",
		"/api/v1/pulses/filters?extra=1",
		"/api/v1/pulses/p1?foo=bar",
		"/api/v1/pulses/p1/indicators?limit=105",
		"/api/v1/pulses/p1/indicators?bad=1",
		"/api/v1/indicators",
		"/api/v1/indicators?value=",
		"/api/v1/indicators?value=1.1.1.1&extra=2",
		"/health?check=1",
	}

	for _, u := range badURLs {
		req := httptest.NewRequest(http.MethodGet, u, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s: expected 400, got %d (%s)", u, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"code":"bad_request"`) {
			t.Fatalf("GET %s: expected bad_request JSON envelope, got %s", u, rec.Body.String())
		}
	}

	// 404 on missing pulse and missing pulse indicators.
	for _, u := range []string{"/api/v1/pulses/missing", "/api/v1/pulses/missing/indicators", "/api/v1/nope"} {
		req := httptest.NewRequest(http.MethodGet, u, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d (%s)", u, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"code":"not_found"`) {
			t.Fatalf("GET %s: expected not_found JSON envelope, got %s", u, rec.Body.String())
		}
	}

	// 500 hides database errors.
	svc.getPulseFn = func(ctx context.Context, id string) (models.PulseRecord, error) {
		return models.PulseRecord{}, errors.New(`ERROR: relation "secret_table" does not exist (SQLSTATE 42P01)`)
	}
	req500 := httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p1", nil)
	rec500 := httptest.NewRecorder()
	router.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}
	if strings.Contains(rec500.Body.String(), "secret_table") || strings.Contains(rec500.Body.String(), "SQLSTATE") {
		t.Fatalf("500 response leaked database error: %s", rec500.Body.String())
	}

	// Write methods rejected cleanly (read-only API).
	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/pulses", nil)
	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/v1/pulses, got %d", recPost.Code)
	}
}

func TestHandler_GetPulseIndicatorsAndLookupSuccess(t *testing.T) {
	svc := &fakeQueryService{
		getPulseFn: func(ctx context.Context, id string) (models.PulseRecord, error) {
			return models.PulseRecord{ID: id, Name: "Test Pulse", IndicatorCount: 2}, nil
		},
		listIndicatorsFn: func(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
			return models.PaginatedIndicators{
				PulseID: pulseID,
				Results: []models.IndicatorRecord{{ID: 1, PulseID: pulseID, Indicator: "192.0.2.1", Type: "IPv4", IsActive: true}},
				Total:   2,
				Limit:   limit,
				Offset:  offset,
			}, nil
		},
		lookupIndicatorFn: func(ctx context.Context, value string, limit, offset int) (models.IndicatorLookupResponse, error) {
			return models.IndicatorLookupResponse{
				Value: value,
				Results: []models.IndicatorPulseMatch{
					{
						Indicator: models.IndicatorRecord{ID: 1, PulseID: "p1", Indicator: value},
						Pulse:     models.PulseRecord{ID: "p1", Name: "Test Pulse"},
					},
				},
				Total:  1,
				Limit:  limit,
				Offset: offset,
			}, nil
		},
	}
	router := NewRouter(svc)

	recPulse := httptest.NewRecorder()
	router.ServeHTTP(recPulse, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p1", nil))
	if recPulse.Code != http.StatusOK || !strings.Contains(recPulse.Body.String(), `"id":"p1"`) {
		t.Fatalf("unexpected get pulse response: %d %s", recPulse.Code, recPulse.Body.String())
	}

	recInds := httptest.NewRecorder()
	router.ServeHTTP(recInds, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p1/indicators?limit=1&offset=1", nil))
	if recInds.Code != http.StatusOK || !strings.Contains(recInds.Body.String(), `"total":2,"limit":1,"offset":1`) {
		t.Fatalf("unexpected list indicators response: %d %s", recInds.Code, recInds.Body.String())
	}

	recLookup := httptest.NewRecorder()
	router.ServeHTTP(recLookup, httptest.NewRequest(http.MethodGet, "/api/v1/indicators?value=192.0.2.1", nil))
	if recLookup.Code != http.StatusOK || svc.capturedLookupValue != "192.0.2.1" || !strings.Contains(recLookup.Body.String(), `"total":1`) {
		t.Fatalf("unexpected lookup response: %d %s", recLookup.Code, recLookup.Body.String())
	}
}

func TestHandler_WithUI_ServesStaticAssetsAndCSP(t *testing.T) {
	svc := &fakeQueryService{}
	uiFS := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html><body>OK</body></html>")},
		"assets/app-123.js": {Data: []byte("console.log('ok');")},
	}
	router := NewRouterWithUI(svc, uiFS, true)

	// GET / serves index.html with same-origin CSP.
	recRoot := httptest.NewRecorder()
	router.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET /: expected 200, got %d (%s)", recRoot.Code, recRoot.Body.String())
	}
	csp := recRoot.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "font-src 'self' data:") {
		t.Fatalf("missing strict same-origin CSP header (with font-src 'self' data:): %q", csp)
	}
	if recRoot.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff")
	}

	// Static asset served cleanly with CSP.
	recJS := httptest.NewRecorder()
	router.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, "/assets/app-123.js", nil))
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), "console.log") {
		t.Fatalf("GET /assets/app-123.js failed: %d %s", recJS.Code, recJS.Body.String())
	}

	// Unknown /api/ path still returns JSON 404 (not UI).
	recAPI404 := httptest.NewRecorder()
	router.ServeHTTP(recAPI404, httptest.NewRequest(http.MethodGet, "/api/v1/unknown", nil))
	if recAPI404.Code != http.StatusNotFound || !strings.Contains(recAPI404.Body.String(), `"code":"not_found"`) {
		t.Fatalf("expected JSON 404 for unknown /api path, got %d %s", recAPI404.Code, recAPI404.Body.String())
	}

	// Unbuilt UI fallback (hasUI=false) does not break /health or /api and returns 404 on /.
	routerNoUI := NewRouterWithUI(svc, nil, false)
	recNoUI := httptest.NewRecorder()
	routerNoUI.ServeHTTP(recNoUI, httptest.NewRequest(http.MethodGet, "/", nil))
	if recNoUI.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on / when UI not built, got %d", recNoUI.Code)
	}
	recHealth := httptest.NewRecorder()
	routerNoUI.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected /health 200 when UI not built, got %d", recHealth.Code)
	}
}

func TestHandler_ListPulsesFiltersAndFilterOptionsEndpoint(t *testing.T) {
	svc := &fakeQueryService{
		filterOptionsFn: func(ctx context.Context) (models.PulseFilterOptions, error) {
			return models.PulseFilterOptions{
				Tags:           []models.FilterOption{{Value: "xenorat", Count: 2}},
				Countries:      []models.FilterOption{{Value: "germany", Count: 1}},
				Industries:     []models.FilterOption{{Value: "finance", Count: 3}},
				IndicatorTypes: []models.FilterOption{{Value: "ipv4", Count: 5}},
			}, nil
		},
	}
	router := NewRouter(svc)

	// 1. GET /api/v1/pulses/filters takes precedence over /api/v1/pulses/{id}.
	recOpts := httptest.NewRecorder()
	router.ServeHTTP(recOpts, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/filters", nil))
	if recOpts.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/pulses/filters: expected 200, got %d (%s)", recOpts.Code, recOpts.Body.String())
	}
	var decodedOpts models.PulseFilterOptions
	if err := json.Unmarshal(recOpts.Body.Bytes(), &decodedOpts); err != nil {
		t.Fatalf("decode filter options: %v", err)
	}
	if len(decodedOpts.Industries) != 1 || decodedOpts.Industries[0].Value != "finance" || decodedOpts.Industries[0].Count != 3 {
		t.Fatalf("unexpected filter options: %+v", decodedOpts)
	}

	// 2. GET /api/v1/pulses with all filter query parameters including keyword q.
	recList := httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/pulses?q=ransomware&tag=XenoRAT&country=Germany&industry=Finance&indicator_type=IPv4&modified_from=2026-02-01&modified_to=2026-02-15&limit=10&offset=5",
		nil,
	)
	router.ServeHTTP(recList, req)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/pulses with filters: expected 200, got %d (%s)", recList.Code, recList.Body.String())
	}
	if svc.capturedLimitOffset != [2]int{10, 5} {
		t.Fatalf("unexpected pagination: %v", svc.capturedLimitOffset)
	}
	if svc.capturedFilters.Search != "ransomware" ||
		svc.capturedFilters.Tag != "XenoRAT" ||
		svc.capturedFilters.Country != "Germany" ||
		svc.capturedFilters.Industry != "Finance" ||
		svc.capturedFilters.IndicatorType != "IPv4" ||
		svc.capturedFilters.ModifiedFrom == nil ||
		svc.capturedFilters.ModifiedTo == nil {
		t.Fatalf("unexpected parsed filters: %+v", svc.capturedFilters)
	}

	// Duplicate q query parameter returns 400.
	recDupQ := httptest.NewRecorder()
	router.ServeHTTP(recDupQ, httptest.NewRequest(http.MethodGet, "/api/v1/pulses?q=one&q=two", nil))
	if recDupQ.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate q param, got %d", recDupQ.Code)
	}
	wantFrom := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if !svc.capturedFilters.ModifiedFrom.Equal(wantFrom) {
		t.Fatalf("expected ModifiedFrom=%v, got %v", wantFrom, svc.capturedFilters.ModifiedFrom)
	}
	if svc.capturedFilters.ModifiedTo.Day() != 15 || svc.capturedFilters.ModifiedTo.Hour() != 23 {
		t.Fatalf("expected ModifiedTo end-of-day on 2026-02-15, got %v", svc.capturedFilters.ModifiedTo)
	}
}

type fakeAnalyticsService struct {
	timelineFn  func(ctx context.Context, days int) ([]models.TimelinePoint, error)
	typesFn     func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	malwareFn   func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	countriesFn func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	industryFn  func(ctx context.Context, days, limit int) ([]models.CategoryCount, error)
	cveFn       func(ctx context.Context, days, limit int) (models.CVETrendsReport, error)
	attackFn    func(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error)
	iocActFn    func(ctx context.Context, days, limit int) (models.IOCActivityReport, error)
	corrFn      func(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error)
}

func (f *fakeAnalyticsService) PulsesOverTime(ctx context.Context, days int) ([]models.TimelinePoint, error) {
	if f.timelineFn != nil {
		return f.timelineFn(ctx, days)
	}
	return []models.TimelinePoint{}, nil
}

func (f *fakeAnalyticsService) IndicatorTypes(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.typesFn != nil {
		return f.typesFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsService) TopMalwareFamilies(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.malwareFn != nil {
		return f.malwareFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsService) TopCountries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.countriesFn != nil {
		return f.countriesFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsService) TopIndustries(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
	if f.industryFn != nil {
		return f.industryFn(ctx, days, limit)
	}
	return []models.CategoryCount{}, nil
}

func (f *fakeAnalyticsService) CVETrends(ctx context.Context, days, limit int) (models.CVETrendsReport, error) {
	if f.cveFn != nil {
		return f.cveFn(ctx, days, limit)
	}
	return models.CVETrendsReport{
		TopCVEs:              []models.CategoryCount{},
		Timeline:             []models.TimelinePoint{},
		SeverityDistribution: []models.CategoryCount{},
	}, nil
}

func (f *fakeAnalyticsService) AttackAnalytics(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error) {
	if f.attackFn != nil {
		return f.attackFn(ctx, days, limit)
	}
	return models.AttackAnalyticsReport{
		Tactics:       []models.AttackTacticGroup{},
		TopTechniques: []models.AttackTechniqueStat{},
	}, nil
}

func (f *fakeAnalyticsService) IOCActivity(ctx context.Context, days, limit int) (models.IOCActivityReport, error) {
	if f.iocActFn != nil {
		return f.iocActFn(ctx, days, limit)
	}
	return models.IOCActivityReport{TopRecurring: []models.RecurringIndicatorStat{}}, nil
}

func (f *fakeAnalyticsService) ThreatCorrelation(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error) {
	if f.corrFn != nil {
		return f.corrFn(ctx, days, limit)
	}
	return models.ThreatCorrelationReport{TopPairs: []models.CorrelatedPulsePair{}}, nil
}

func TestHandler_AnalyticsEndpointsAndClickHouseDownResilience(t *testing.T) {
	pgSvc := &fakeQueryService{}
	var seenDays []int
	analyticsSvc := &fakeAnalyticsService{
		timelineFn: func(ctx context.Context, days int) ([]models.TimelinePoint, error) {
			seenDays = append(seenDays, days)
			return []models.TimelinePoint{{Date: "2026-12-16", Count: 4}}, nil
		},
		typesFn: func(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
			seenDays = append(seenDays, days)
			return []models.CategoryCount{{Name: "IPv4", Count: 12}}, nil
		},
		malwareFn: func(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
			seenDays = append(seenDays, days)
			return []models.CategoryCount{{Name: "XenoRAT", Count: 2}}, nil
		},
		countriesFn: func(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
			seenDays = append(seenDays, days)
			return []models.CategoryCount{{Name: "Germany", Count: 3}}, nil
		},
		industryFn: func(ctx context.Context, days, limit int) ([]models.CategoryCount, error) {
			seenDays = append(seenDays, days)
			return []models.CategoryCount{{Name: "Finance", Count: 5}}, nil
		},
		cveFn: func(ctx context.Context, days, limit int) (models.CVETrendsReport, error) {
			seenDays = append(seenDays, days)
			return models.CVETrendsReport{
				TopCVEs:              []models.CategoryCount{{Name: "CVE-2026-142748", Count: 3}},
				Timeline:             []models.TimelinePoint{{Date: "2026-12-16", Count: 2}},
				Granularity:          "day",
				PulsesWithCVEs:       2,
				DistinctCVECount:     1,
				TotalCVEObservations: 3,
				CVSSAvailable:        false,
				SeverityDistribution: []models.CategoryCount{},
			}, nil
		},
		attackFn: func(ctx context.Context, days, limit int) (models.AttackAnalyticsReport, error) {
			seenDays = append(seenDays, days)
			return models.AttackAnalyticsReport{
				Tactics:           []models.AttackTacticGroup{{Tactic: "Execution", PulseCount: 4, TechniqueCount: 1}},
				TopTechniques:     []models.AttackTechniqueStat{{AttackID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution", PulseCount: 4}},
				TotalMappedPulses: 4,
			}, nil
		},
		iocActFn: func(ctx context.Context, days, limit int) (models.IOCActivityReport, error) {
			seenDays = append(seenDays, days)
			return models.IOCActivityReport{
				TotalActiveRecords:  10,
				DistinctActiveCount: 8,
				NewlyObservedCount:  5,
				RecurringCount:      2,
				InactiveSoftDeleted: 1,
				TopRecurring:        []models.RecurringIndicatorStat{{Indicator: "192.0.2.99", Type: "IPv4", PulseCount: 2}},
			}, nil
		},
		corrFn: func(ctx context.Context, days, limit int) (models.ThreatCorrelationReport, error) {
			seenDays = append(seenDays, days)
			return models.ThreatCorrelationReport{
				Summary: models.CorrelationSignalSummary{TotalPairs: 1, PulsesLinkedByIOCs: 2},
				TopPairs: []models.CorrelatedPulsePair{{
					PulseAID:       "p1",
					PulseAName:     "Pulse One",
					PulseBID:       "p2",
					PulseBName:     "Pulse Two",
					SharedIOCCount: 2,
					Score:          10,
				}},
			}, nil
		},
	}

	router := NewRouterWithAnalytics(pgSvc, analyticsSvc, nil, false)
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/api/v1/analytics/pulses-over-time?days=7", `"date":"2026-12-16","count":4`},
		{"/api/v1/analytics/pulses-over-time?days=0", `"granularity":"month"`},
		{"/api/v1/analytics/indicator-types?days=7&limit=5", `"name":"IPv4","count":12`},
		{"/api/v1/analytics/malware-families?days=0&limit=5", `"name":"XenoRAT","count":2`},
		{"/api/v1/analytics/countries?days=30&limit=5", `"name":"Germany","count":3`},
		{"/api/v1/analytics/industries?days=90&limit=5", `"name":"Finance","count":5`},
		{"/api/v1/analytics/cve-trends?days=30&limit=5", `"name":"CVE-2026-142748","count":3`},
		{"/api/v1/analytics/mitre-attack?days=7&limit=5", `"attack_id":"T1059"`},
		{"/api/v1/analytics/ioc-activity?days=90&limit=5", `"inactive_soft_deleted":1`},
		{"/api/v1/analytics/correlations?days=0&limit=5", `"total_pairs":1`},
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("GET %s = %d %s (want %s)", tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}

	wantDays := []int{7, 0, 7, 0, 30, 90, 30, 7, 90, 0}
	if len(seenDays) != len(wantDays) {
		t.Fatalf("expected %d calls, got %v", len(wantDays), seenDays)
	}
	for i := range wantDays {
		if seenDays[i] != wantDays[i] {
			t.Fatalf("call %d days=%d, want %d (all=%v)", i, seenDays[i], wantDays[i], seenDays)
		}
	}

	// Bad parameters return 400.
	for _, badPath := range []string{
		"/api/v1/analytics/pulses-over-time?days=999",
		"/api/v1/analytics/pulses-over-time?days=-1",
		"/api/v1/analytics/malware-families?days=-5",
	} {
		recBad := httptest.NewRecorder()
		router.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, badPath, nil))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", badPath, recBad.Code)
		}
	}

	// When ClickHouse is down/unavailable, analytics returns 503 while /health and /api/v1/pulses stay 200!
	downSvc := services.NewClickHouseQueryService(nil, time.Second)
	downRouter := NewRouterWithAnalytics(pgSvc, downSvc, nil, false)

	recAnalyticsDown := httptest.NewRecorder()
	downRouter.ServeHTTP(recAnalyticsDown, httptest.NewRequest(http.MethodGet, "/api/v1/analytics/pulses-over-time", nil))
	if recAnalyticsDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ClickHouse unavailable, got %d (%s)", recAnalyticsDown.Code, recAnalyticsDown.Body.String())
	}

	recHealth := httptest.NewRecorder()
	downRouter.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected /health 200 when ClickHouse is down, got %d", recHealth.Code)
	}

	recPulses := httptest.NewRecorder()
	downRouter.ServeHTTP(recPulses, httptest.NewRequest(http.MethodGet, "/api/v1/pulses", nil))
	if recPulses.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/pulses 200 when ClickHouse is down, got %d", recPulses.Code)
	}
}

func TestHandler_AIEndpointsSecurityConcurrencyAndOffline(t *testing.T) {
	pgSvc := &fakeQueryService{
		filterOptionsFn: func(context.Context) (models.PulseFilterOptions, error) {
			return models.PulseFilterOptions{
				Tags:           []models.FilterOption{{Value: "ransomware", Count: 5}},
				Countries:      []models.FilterOption{{Value: "united states", Count: 4}},
				Industries:     []models.FilterOption{{Value: "healthcare", Count: 3}},
				IndicatorTypes: []models.FilterOption{{Value: "IPv4", Count: 10}},
			}, nil
		},
		getPulseFn: func(_ context.Context, id string) (models.PulseRecord, error) {
			if id == "missing" {
				return models.PulseRecord{}, repository.ErrNotFound
			}
			return models.PulseRecord{
				ID:          id,
				Name:        "Sample Malware Campaign",
				Description: "Observed Cobalt Strike C2 activity.",
				TLP:         "amber",
				Tags:        []string{"ransomware"},
			}, nil
		},
		listIndicatorsFn: func(_ context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
			return models.PaginatedIndicators{
				PulseID: pulseID,
				Total:   1,
				Results: []models.IndicatorRecord{{ID: 1, PulseID: pulseID, Type: "IPv4", Indicator: "203.0.113.10", IsActive: true}},
			}, nil
		},
	}

	inFlightStarted := make(chan struct{}, 1)
	releaseInFlight := make(chan struct{})
	blockFirstCall := false

	fakeOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Think    *bool  `json:"think"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
			Options struct {
				NumCtx int `json:"num_ctx"`
			} `json:"options"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Think == nil || *req.Think {
			t.Fatalf("expected think=false")
		}
		if req.Options.NumCtx != 4096 {
			t.Fatalf("expected num_ctx=4096, got %d", req.Options.NumCtx)
		}

		if blockFirstCall {
			select {
			case inFlightStarted <- struct{}{}:
			default:
			}
			<-releaseInFlight
		}

		w.Header().Set("Content-Type", "application/json")
		if len(req.Messages) > 1 && strings.Contains(req.Messages[1].Content, "<untrusted_otx_data>") {
			_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"summary\":\"Plain-text pulse summary.\",\"key_themes\":[\"C2 activity\"],\"suggested_checks\":[\"Search proxy logs for 203.0.113.10\"],\"caveats\":[]}"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"q\":\"\",\"tag\":\"ransomware\",\"country\":\"United States\",\"industry\":\"healthcare\",\"indicator_type\":\"ipv4\",\"modified_from\":\"\",\"modified_to\":\"\",\"unapplied_parts\":[],\"notes\":\"Matched filters\"}"}}`))
	}))
	defer fakeOllama.Close()

	client, err := clients.NewHTTPOllamaClient(fakeOllama.URL, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	aiSvc := services.NewOllamaAIService(pgSvc, client, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	router := NewRouterWithAnalyticsAndAI(pgSvc, nil, aiSvc, 120*time.Second, []string{"127.0.0.1:8080", "127.0.0.1:5174"}, nil, false)

	// 1. Foreign Host -> 403
	reqBadHost := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`{"question":"ransomware"}`))
	reqBadHost.Host = "evil.example"
	reqBadHost.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Foreign Origin -> 403
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`{"question":"ransomware"}`))
	reqBadOrigin.Host = "127.0.0.1:8080"
	reqBadOrigin.Header.Set("Origin", "https://attacker.example")
	reqBadOrigin.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqBadOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Non-JSON Content-Type -> 415
	reqBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`question=ransomware`))
	reqBadCT.Host = "127.0.0.1:8080"
	reqBadCT.Header.Set("Origin", "http://127.0.0.1:8080")
	reqBadCT.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqBadCT)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain Content-Type, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Valid Search + Explain requests -> 200
	reqSearch := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`{"question":"ransomware US healthcare ipv4"}`))
	reqSearch.Host = "127.0.0.1:5174"
	reqSearch.Header.Set("Origin", "http://127.0.0.1:5174")
	reqSearch.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqSearch)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ai_generated":true`) || !strings.Contains(rec.Body.String(), `"indicator_type":"IPv4"`) {
		t.Fatalf("expected valid AI search 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	reqExplain := httptest.NewRequest(http.MethodPost, "/api/v1/ai/explain-pulse", strings.NewReader(`{"pulse_id":"p1"}`))
	reqExplain.Host = "127.0.0.1:8080"
	reqExplain.Header.Set("Origin", "http://127.0.0.1:8080")
	reqExplain.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, reqExplain)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Plain-text pulse summary."`) {
		t.Fatalf("expected valid AI explain 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. Concurrent second AI request while one is running -> 429
	blockFirstCall = true
	firstDone := make(chan int, 1)
	go func() {
		r1 := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`{"question":"hold lock"}`))
		r1.Host = "127.0.0.1:8080"
		r1.Header.Set("Content-Type", "application/json")
		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, r1)
		firstDone <- w1.Code
	}()
	<-inFlightStarted

	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/ai/explain-pulse", strings.NewReader(`{"pulse_id":"p1"}`))
	r2.Host = "127.0.0.1:8080"
	r2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, r2)
	close(releaseInFlight)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when AI request already in flight, got %d (%s)", w2.Code, w2.Body.String())
	}
	if code1 := <-firstDone; code1 != http.StatusOK {
		t.Fatalf("expected first request 200, got %d", code1)
	}

	// 6. Ollama offline -> 503 for AI endpoints while /health and /api/v1/pulses stay 200.
	fakeOllama.Close()
	rDown := httptest.NewRequest(http.MethodPost, "/api/v1/ai/search-filters", strings.NewReader(`{"question":"ransomware"}`))
	rDown.Host = "127.0.0.1:8080"
	rDown.Header.Set("Content-Type", "application/json")
	wDown := httptest.NewRecorder()
	router.ServeHTTP(wDown, rDown)
	if wDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Ollama offline, got %d (%s)", wDown.Code, wDown.Body.String())
	}

	wHealth := httptest.NewRecorder()
	router.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("expected /health 200 when Ollama is offline, got %d", wHealth.Code)
	}
}

func TestHandler_AIAskEndpointGuardsAndRetrievalDegradation(t *testing.T) {
	pgSvc := &fakeQueryService{}
	fakeOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"answer\":\"Verified source [1] explains NemesIIS. Fake [5] ignored.\",\"cited_sources\":[1,5],\"caveats\":[]}"}}`))
	}))
	defer fakeOllama.Close()

	fakeRetrieval := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total_candidates":1,"results":[{"pulse_id":"p1","name":"NemesIIS","modified":"2026-12-16T00:00:00Z","snippet":"IIS RCE details","matched_on":["bm25"],"tags":["iis"],"targeted_countries":[],"industries":[],"score":4.2}]}`))
	}))
	defer fakeRetrieval.Close()

	ollamaClient, err := clients.NewHTTPOllamaClient(fakeOllama.URL, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	if err != nil {
		t.Fatalf("NewHTTPOllamaClient: %v", err)
	}
	retClient, err := clients.NewHTTPRetrievalClient(fakeRetrieval.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient: %v", err)
	}
	aiSvc := services.NewOllamaAIServiceWithRetrieval(pgSvc, ollamaClient, retClient, "qwen3.5:4b", 120*time.Second, "10m", 4096)
	router := NewRouterWithAnalyticsAndAI(pgSvc, nil, aiSvc, 120*time.Second, []string{"127.0.0.1:8080"}, nil, false)

	// Require application/json and valid Host/Origin
	badCT := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(`{"question":"test"}`))
	badCT.Host = "127.0.0.1:8080"
	badCT.Header.Set("Content-Type", "text/plain")
	wBadCT := httptest.NewRecorder()
	router.ServeHTTP(wBadCT, badCT)
	if wBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for non-JSON Content-Type, got %d", wBadCT.Code)
	}

	badOrigin := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(`{"question":"test"}`))
	badOrigin.Host = "127.0.0.1:8080"
	badOrigin.Header.Set("Origin", "https://evil.example")
	badOrigin.Header.Set("Content-Type", "application/json")
	wBadOrigin := httptest.NewRecorder()
	router.ServeHTTP(wBadOrigin, badOrigin)
	if wBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d", wBadOrigin.Code)
	}

	// Valid Ask request -> 200 with rejected citation filtered out
	goodReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(`{"question":"Tell me about NemesIIS"}`))
	goodReq.Host = "127.0.0.1:8080"
	goodReq.Header.Set("Origin", "http://127.0.0.1:8080")
	goodReq.Header.Set("Content-Type", "application/json")
	wGood := httptest.NewRecorder()
	router.ServeHTTP(wGood, goodReq)
	if wGood.Code != http.StatusOK {
		t.Fatalf("expected valid Ask 200, got %d (%s)", wGood.Code, wGood.Body.String())
	}
	var gotAsk models.AIAskResponse
	if err := json.Unmarshal(wGood.Body.Bytes(), &gotAsk); err != nil {
		t.Fatalf("decode Ask response: %v", err)
	}
	if strings.Contains(gotAsk.Answer, "[5]") || !strings.Contains(gotAsk.Answer, "[1]") || len(gotAsk.CitedSources) != 1 || gotAsk.CitedSources[0] != 1 || len(gotAsk.RejectedCitations) != 1 || gotAsk.RejectedCitations[0] != 5 {
		t.Fatalf("unexpected Ask citation validation output: %+v", gotAsk)
	}

	// When Rust retrieval server is down -> /api/v1/ai/ask returns 503 while /health stays 200.
	fakeRetrieval.Close()
	rRetDown := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(`{"question":"Tell me about NemesIIS"}`))
	rRetDown.Host = "127.0.0.1:8080"
	rRetDown.Header.Set("Content-Type", "application/json")
	wRetDown := httptest.NewRecorder()
	router.ServeHTTP(wRetDown, rRetDown)
	if wRetDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Rust retrieval down, got %d (%s)", wRetDown.Code, wRetDown.Body.String())
	}

	wHealth := httptest.NewRecorder()
	router.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("expected /health 200 when Rust retrieval is down, got %d", wHealth.Code)
	}
}

func TestHandler_MultiProviderNVIDIAAndMoonshotEndToEnd(t *testing.T) {
	const nvidiaKey = "nvapi_handler_secret_never_expose"
	pgSvc := &fakeQueryService{
		getPulseFn: func(_ context.Context, id string) (models.PulseRecord, error) {
			return models.PulseRecord{
				ID:          id,
				Name:        "NemesIIS",
				Description: "Observed ransomware and IIS C2 activity.",
				TLP:         "white",
			}, nil
		},
		listIndicatorsFn: func(_ context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
			return models.PaginatedIndicators{PulseID: pulseID, Total: 0, Results: []models.IndicatorRecord{}}, nil
		},
	}

	fakeOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":"{\"summary\":\"Local summary\",\"key_themes\":[],\"suggested_checks\":[],\"caveats\":[]}"}}`))
	}))
	defer fakeOllama.Close()

	fakeNVIDIA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || r.Header.Get("Authorization") != "Bearer "+nvidiaKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		msgs, _ := body["messages"].([]any)
		var content string
		if len(msgs) > 1 && strings.Contains(fmt.Sprint(msgs[1]), `"question"`) {
			content = `{"answer":"NVIDIA matched [1] and rejected [8].","cited_sources":[1,8],"caveats":[]}`
		} else {
			content = `{"summary":"NVIDIA pulse summary.","key_themes":["Ransomware"],"suggested_checks":["Block IOC"],"caveats":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{"id":"chatcmpl-nvidia","choices":[{"message":{"role":"assistant","content":%q}}]}`, content)))
	}))
	defer fakeNVIDIA.Close()

	fakeRetrieval := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total_candidates":1,"results":[{"pulse_id":"p1","name":"NemesIIS","modified":"2026-12-16T00:00:00Z","snippet":"IIS RCE details","matched_on":["bm25"],"tags":["iis"],"targeted_countries":[],"industries":[],"score":4.2}]}`))
	}))
	defer fakeRetrieval.Close()

	ollamaClient, _ := clients.NewHTTPOllamaClient(fakeOllama.URL, "qwen3.5:4b", 30*time.Second, "10m", 4096)
	nvidiaClient, err := clients.NewHTTPOpenAICompatClient(clients.OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  fakeNVIDIA.URL,
		APIKey:   nvidiaKey,
		Model:    "moonshotai/kimi-k2-instruct",
		Timeout:  30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient: %v", err)
	}
	retClient, _ := clients.NewHTTPRetrievalClient(fakeRetrieval.URL, 5*time.Second)

	aiSvc := services.NewMultiProviderAIService(
		pgSvc,
		retClient,
		[]services.AIProviderRegistration{
			{ID: services.AIProviderOllama, Label: services.AIProviderLabelOllama, Model: "qwen3.5:4b", Cloud: false, Client: ollamaClient},
			{ID: services.AIProviderNVIDIA, Label: services.AIProviderLabelNVIDIA, Model: "moonshotai/kimi-k2-instruct", Cloud: true, Client: nvidiaClient},
		},
		30*time.Second,
		"10m",
		4096,
	)
	router := NewRouterWithAnalyticsAndAI(pgSvc, nil, aiSvc, 30*time.Second, []string{"127.0.0.1:8080"}, nil, false)

	// /api/v1/ai/status exposes ollama + nvidia (with label), hides unconfigured moonshot, never leaks nvidiaKey.
	stRec := httptest.NewRecorder()
	router.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/v1/ai/status", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d", stRec.Code)
	}
	if strings.Contains(stRec.Body.String(), nvidiaKey) || strings.Contains(stRec.Body.String(), fakeNVIDIA.URL) {
		t.Fatalf("status must never leak API keys or cloud URLs: %s", stRec.Body.String())
	}
	var st models.AIStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if len(st.Providers) != 2 || st.Providers[1].ID != "nvidia" || st.Providers[1].Label != "NVIDIA (cloud, Kimi)" {
		t.Fatalf("unexpected providers in status: %+v", st.Providers)
	}

	// Ask using NVIDIA validates citations cleanly.
	askReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(`{"question":"Tell me about NemesIIS","provider":"nvidia"}`))
	askReq.Host = "127.0.0.1:8080"
	askReq.Header.Set("Content-Type", "application/json")
	askRec := httptest.NewRecorder()
	router.ServeHTTP(askRec, askReq)
	if askRec.Code != http.StatusOK {
		t.Fatalf("NVIDIA Ask expected 200, got %d (%s)", askRec.Code, askRec.Body.String())
	}
	var askResp models.AIAskResponse
	_ = json.Unmarshal(askRec.Body.Bytes(), &askResp)
	if askResp.Provider != "nvidia" || askResp.Model != "moonshotai/kimi-k2-instruct" || len(askResp.CitedSources) != 1 || len(askResp.RejectedCitations) != 1 {
		t.Fatalf("unexpected NVIDIA Ask response: %+v", askResp)
	}

	// Explain using NVIDIA succeeds.
	expReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/explain-pulse", strings.NewReader(`{"pulse_id":"p1","provider":"nvidia"}`))
	expReq.Host = "127.0.0.1:8080"
	expReq.Header.Set("Content-Type", "application/json")
	expRec := httptest.NewRecorder()
	router.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Body.String(), `"provider":"nvidia"`) {
		t.Fatalf("NVIDIA Explain expected 200, got %d (%s)", expRec.Code, expRec.Body.String())
	}

	// Requesting unconfigured moonshot returns 503.
	unconfReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/explain-pulse", strings.NewReader(`{"pulse_id":"p1","provider":"moonshot"}`))
	unconfReq.Host = "127.0.0.1:8080"
	unconfReq.Header.Set("Content-Type", "application/json")
	unconfRec := httptest.NewRecorder()
	router.ServeHTTP(unconfRec, unconfReq)
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured provider expected 503, got %d (%s)", unconfRec.Code, unconfRec.Body.String())
	}
}

func TestHandler_AskQuestionCountLookupAndMixedPaths(t *testing.T) {
	pgSvc := &fakeQueryService{}
	anSvc := &fakeAnalyticsService{
		typesFn: func(_ context.Context, days, limit int) ([]models.CategoryCount, error) {
			return []models.CategoryCount{
				{Name: "IPv4", Count: 500},
				{Name: "domain", Count: 250},
			}, nil
		},
	}

	retrievalHits := 0
	fakeRet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		retrievalHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total_candidates":1,"results":[{"pulse_id":"p1","name":"NemesIIS","modified":"2026-12-16T00:00:00Z","snippet":"IIS RCE details","matched_on":["bm25"],"tags":["iis"],"targeted_countries":[],"industries":[],"score":4.2}]}`))
	}))
	defer fakeRet.Close()

	fakeModel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sys := body.Messages[0].Content
		usr := body.Messages[1].Content

		var reply string
		switch {
		case strings.Contains(sys, "Classify a ThreatScope user question BEFORE retrieval"):
			if strings.Contains(usr, "CVE-2026-142748") {
				reply = `{"intent":"mixed","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":"CVE counts require Pulses search."}`
			} else if strings.Contains(usr, "indicator type") {
				reply = `{"intent":"count_or_rank","metric":"indicator_types","days":30,"limit":10,"country":"","industry":"","mixed_reason":""}`
			} else {
				reply = `{"intent":"lookup","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":""}`
			}
		case strings.Contains(sys, "ONLY the exact analytics numbers"):
			// Intentionally return a wrong total (123 instead of 750) to verify Go HTTP handler returns ClickHouse numbers unchanged.
			reply = `{"answer":"There are 123 total indicators."}`
		default:
			reply = `{"answer":"NemesIIS uses IIS [1].","cited_sources":[1],"caveats":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{"model":"qwen3.5:4b","done":true,"message":{"role":"assistant","content":%q}}`, reply)))
	}))
	defer fakeModel.Close()

	ollamaClient, _ := clients.NewHTTPOllamaClient(fakeModel.URL, "qwen3.5:4b", 30*time.Second, "10m", 4096)
	retClient, _ := clients.NewHTTPRetrievalClient(fakeRet.URL, 5*time.Second)

	aiSvc := services.NewMultiProviderAIServiceWithAnalytics(
		pgSvc,
		retClient,
		anSvc,
		[]services.AIProviderRegistration{
			{ID: services.AIProviderOllama, Label: services.AIProviderLabelOllama, Model: "qwen3.5:4b", Cloud: false, Client: ollamaClient},
		},
		30*time.Second,
		"10m",
		4096,
	)
	router := NewRouterWithAnalyticsAndAI(pgSvc, anSvc, aiSvc, 30*time.Second, []string{"127.0.0.1:8080"}, nil, false)

	postAsk := func(payload string) models.AIAskResponse {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(payload))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/ai/ask(%s) expected 200, got %d (%s)", payload, rec.Code, rec.Body.String())
		}
		var out models.AIAskResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode Ask response: %v", err)
		}
		return out
	}

	// 1. Count question: returns real ClickHouse sum 750 unchanged despite fake LLM trying 123.
	countResp := postAsk(`{"question":"What is the indicator type breakdown?"}`)
	if countResp.Path != "analytics" || countResp.AnalyticsTotal != 750 || len(countResp.AnalyticsItems) != 2 {
		t.Fatalf("unexpected analytics path response: %+v", countResp)
	}
	if strings.Contains(countResp.Answer, "123") || !strings.Contains(countResp.Answer, "750") {
		t.Fatalf("expected deterministic fallback keeping 750 and overriding 123, got %q", countResp.Answer)
	}

	// 2. CVE count question: handled directly via read-only PostgreSQL count_pulses tool without hitting retrieval.
	mixedResp := postAsk(`{"question":"How many pulses mention CVE-2026-142748?"}`)
	if mixedResp.Path != "tool" || mixedResp.AIGenerated || retrievalHits != 0 || !strings.Contains(mixedResp.Answer, "CVE-2026-142748") {
		t.Fatalf("unexpected tool CVE count response (retrievalHits=%d): %+v", retrievalHits, mixedResp)
	}

	// 3. Lookup question: runs retrieval and returns cited sources.
	lookupResp := postAsk(`{"question":"What does NemesIIS target?"}`)
	if lookupResp.Path != "retrieval" || retrievalHits != 1 || len(lookupResp.CitedSources) != 1 || lookupResp.CitedSources[0] != 1 {
		t.Fatalf("unexpected lookup path response (retrievalHits=%d): %+v", retrievalHits, lookupResp)
	}
}

func TestHandler_EnhancedSubscribedPulsesFiltersAndRelatedEndpoint(t *testing.T) {
	svc := &fakeQueryService{
		relatedPulsesFn: func(_ context.Context, id string, limit int) (models.RelatedPulsesResponse, error) {
			if id == "missing" {
				return models.RelatedPulsesResponse{}, repository.ErrNotFound
			}
			return models.RelatedPulsesResponse{
				PulseID: id,
				Limit:   limit,
				Results: []models.RelatedPulseMatch{
					{
						Pulse:           models.PulseRecord{ID: "p-related-1", Name: "Sibling Threat"},
						Score:           7,
						SharedIOCCount:  1,
						SharedIOCs:      []string{"198.51.100.7"},
						SharedMalware:   []string{"cobalt strike"},
						SharedCVEs:      []string{},
						SharedAttackIDs: []string{"T1059.001"},
						Reasons:         []string{"1 shared active IOC(s): 198.51.100.7"},
					},
				},
			}, nil
		},
	}
	router := NewRouter(svc)

	// New filter query parameters + combined industry + indicator_type forwarded cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pulses?malware=Cobalt+Strike&cve=CVE-2026-142748&attack_id=T1059.001&author=AlienVault&industry=finance&indicator_type=IPv4", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for enhanced pulse filters, got %d (%s)", rec.Code, rec.Body.String())
	}
	if svc.capturedFilters.Malware != "Cobalt Strike" ||
		svc.capturedFilters.CVE != "CVE-2026-142748" ||
		svc.capturedFilters.AttackID != "T1059.001" ||
		svc.capturedFilters.Author != "AlienVault" ||
		svc.capturedFilters.Industry != "finance" ||
		svc.capturedFilters.IndicatorType != "IPv4" {
		t.Fatalf("unexpected captured filters: %+v", svc.capturedFilters)
	}

	// Removed severity query parameter -> rejected cleanly as unknown parameter (400).
	recRemovedSev := httptest.NewRequest(http.MethodGet, "/api/v1/pulses?severity=critical", nil)
	recSev := httptest.NewRecorder()
	router.ServeHTTP(recSev, recRemovedSev)
	if recSev.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when removed severity query param is sent, got %d", recSev.Code)
	}

	// Related pulses endpoint -> 200, 404, 400.
	recRel := httptest.NewRecorder()
	router.ServeHTTP(recRel, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p-main/related?limit=3", nil))
	if recRel.Code != http.StatusOK || !strings.Contains(recRel.Body.String(), `"p-related-1"`) || !strings.Contains(recRel.Body.String(), `"1 shared active IOC(s): 198.51.100.7"`) {
		t.Fatalf("unexpected /related response: %d %s", recRel.Code, recRel.Body.String())
	}

	recMissing := httptest.NewRecorder()
	router.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/missing/related", nil))
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown pulse /related, got %d", recMissing.Code)
	}

	recBadLim := httptest.NewRecorder()
	router.ServeHTTP(recBadLim, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p-main/related?limit=99", nil))
	if recBadLim.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized /related limit, got %d", recBadLim.Code)
	}
}

func TestHandler_PulseTimelineEndpoint(t *testing.T) {
	created := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	svc := &fakeQueryService{
		pulseTimelineFn: func(ctx context.Context, pulseID string) (models.PulseTimelineResponse, error) {
			if pulseID == "missing" {
				return models.PulseTimelineResponse{}, repository.ErrNotFound
			}
			return models.PulseTimelineResponse{
				PulseID:                    pulseID,
				PulseCreated:               &created,
				TotalActiveIndicators:      3,
				IndicatorsWithTimestamp:    2,
				IndicatorsMissingTimestamp: 1,
				MissingTimestamps:          []string{"Pulse modified timestamp not recorded", "1 active indicator(s) missing timestamp"},
				Events: []models.PulseTimelineEvent{
					{
						Timestamp:      &created,
						TimestampLabel: created.Format(time.RFC3339),
						Precision:      "exact",
						Source:         "pulse",
						Title:          "Pulse created",
					},
				},
			}, nil
		},
	}
	router := NewRouter(svc)

	recOK := httptest.NewRecorder()
	router.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p1/timeline", nil))
	if recOK.Code != http.StatusOK || !strings.Contains(recOK.Body.String(), `"indicators_missing_timestamp":1`) {
		t.Fatalf("unexpected /timeline response: %d %s", recOK.Code, recOK.Body.String())
	}

	recNotFound := httptest.NewRecorder()
	router.ServeHTTP(recNotFound, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/missing/timeline", nil))
	if recNotFound.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown pulse timeline, got %d", recNotFound.Code)
	}

	recBadQuery := httptest.NewRecorder()
	router.ServeHTTP(recBadQuery, httptest.NewRequest(http.MethodGet, "/api/v1/pulses/p1/timeline?foo=bar", nil))
	if recBadQuery.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for extra query param on timeline, got %d", recBadQuery.Code)
	}
}


func TestHandler_AskQuestionTracePaths(t *testing.T) {
	pgSvc := &fakeQueryService{}
	anSvc := &fakeAnalyticsService{
		timelineFn: func(_ context.Context, days int) ([]models.TimelinePoint, error) {
			return []models.TimelinePoint{
				{Date: "2026-12-10", Count: 18},
				{Date: "2026-12-11", Count: 24},
			}, nil
		},
	}

	fakeRet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total_candidates": 2,
			"results": [
				{
					"pulse_id": "p-phish-100",
					"name": "APT Phishing Kit Telemetry",
					"modified": "2026-12-12T00:00:00Z",
					"snippet": "Adversary-in-the-middle phishing kit targeting SSO portals.",
					"matched_on": ["name", "tags"],
					"tags": ["phishing", "sso"],
					"targeted_countries": ["United States"],
					"industries": ["Technology"],
					"score": 7.91
				}
			]
		}`))
	}))
	defer fakeRet.Close()

	fakeModel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sys := body.Messages[0].Content
		usr := body.Messages[1].Content

		var reply string
		switch {
		case strings.Contains(sys, "Classify a ThreatScope user question BEFORE retrieval"):
			if strings.Contains(usr, "explain their techniques") {
				reply = `{"intent":"mixed","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":"Cannot compute an exact count of phishing attacks while simultaneously summarizing campaign techniques."}`
			} else if strings.Contains(usr, "How many threat pulses were added recently") {
				reply = `{"intent":"count_or_rank","metric":"pulses_over_time","days":30,"limit":10,"country":"","industry":"","mixed_reason":""}`
			} else {
				reply = `{"intent":"lookup","metric":"","days":-1,"limit":10,"country":"","industry":"","mixed_reason":""}`
			}
		case strings.Contains(sys, "ONLY the exact analytics numbers"):
			reply = `{"answer":"Live ClickHouse analytics recorded 42 collected pulses across the last 30 days."}`
		default:
			reply = `{"answer":"Recent phishing campaigns rely on adversary-in-the-middle kits targeting SSO logins [1].","cited_sources":[1],"caveats":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{
			"id": "cmpl-http-trace",
			"choices": [{"message": {"role": "assistant", "content": %q}}],
			"usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150}
		}`, reply)))
	}))
	defer fakeModel.Close()

	aiClient, err := clients.NewHTTPOpenAICompatClient(clients.OpenAICompatConfig{
		Provider: "nvidia",
		BaseURL:  fakeModel.URL,
		APIKey:   "nvapi_http_trace_key",
		Model:    "moonshotai/kimi-k3.1-pro",
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPOpenAICompatClient failed: %v", err)
	}
	retClient, err := clients.NewHTTPRetrievalClient(fakeRet.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPRetrievalClient failed: %v", err)
	}

	aiSvc := services.NewMultiProviderAIServiceWithAnalytics(
		pgSvc,
		retClient,
		anSvc,
		[]services.AIProviderRegistration{
			{ID: services.AIProviderNVIDIA, Label: services.AIProviderLabelNVIDIA, Model: "moonshotai/kimi-k3.1-pro", Cloud: true, Client: aiClient},
		},
		30*time.Second,
		"10m",
		4096,
	)
	router := NewRouterWithAnalyticsAndAI(pgSvc, anSvc, aiSvc, 30*time.Second, []string{"127.0.0.1:8080"}, nil, false)

	postJSON := func(payload string) ([]byte, models.AIAskResponse) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ai/ask", strings.NewReader(payload))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/ai/ask expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var parsed models.AIAskResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("decode response failed: %v", err)
		}
		return rec.Body.Bytes(), parsed
	}

	// Verify include_trace=false omits trace.
	rawOff, offResp := postJSON(`{"question":"What are the recent phishing campaigns?","include_trace":false}`)
	if offResp.Trace != nil || strings.Contains(string(rawOff), `"trace"`) {
		t.Fatalf("expected trace omitted when include_trace=false, got: %s", string(rawOff))
	}

	// 1. Lookup
	rawLookup, lookupResp := postJSON(`{"question":"What are the recent phishing campaigns?","include_trace":true}`)
	if lookupResp.Path != "retrieval" || lookupResp.Trace == nil || lookupResp.Trace.Retrieval == nil || lookupResp.Trace.Analytics != nil {
		t.Fatalf("unexpected lookup HTTP trace: %+v", lookupResp)
	}
	if strings.Contains(fmt.Sprintf("%+v", lookupResp.Trace), "nvapi_http_trace_key") {
		t.Fatal("API key must never appear in trace output")
	}
	t.Logf("TRACE_EXAMPLE_LOOKUP=%s", string(rawLookup))

	// 2. Analytics
	rawAna, anaResp := postJSON(`{"question":"How many threat pulses were added recently?","include_trace":true}`)
	if anaResp.Path != "analytics" || anaResp.Trace == nil || anaResp.Trace.Analytics == nil || anaResp.Trace.Retrieval != nil || anaResp.Trace.Analytics.TotalResult != 42 {
		t.Fatalf("unexpected analytics HTTP trace: %+v", anaResp)
	}
	t.Logf("TRACE_EXAMPLE_ANALYTICS=%s", string(rawAna))

	// 3. Mixed
	rawMixed, mixedResp := postJSON(`{"question":"How many phishing attacks happened and explain their techniques?","include_trace":true}`)
	if mixedResp.Path != "mixed" || mixedResp.Trace == nil || mixedResp.Trace.Classification == nil || mixedResp.Trace.Retrieval != nil || mixedResp.Trace.Analytics != nil {
		t.Fatalf("unexpected mixed HTTP trace: %+v", mixedResp)
	}
	t.Logf("TRACE_EXAMPLE_MIXED=%s", string(rawMixed))
}

type stubCollectionStatusProvider struct {
	status models.CollectionStatusResponse
	err    error
}

func (s *stubCollectionStatusProvider) GetCollectionStatus(ctx context.Context) (models.CollectionStatusResponse, error) {
	return s.status, s.err
}

func TestCollectionStatusEndpoint(t *testing.T) {
	lastOK := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	provider := &stubCollectionStatusProvider{
		status: models.CollectionStatusResponse{
			Source:               repository.DefaultCheckpointSource,
			Enabled:              true,
			Running:              false,
			Status:               "ok",
			IntervalSeconds:      1800,
			LastSuccessfulSyncAt: &lastOK,
			PulsesFetched:        20,
			PulsesInserted:       4,
			PulsesUpdated:        2,
		},
	}

	router := NewRouterWithAnalyticsAIAndCollection(&fakeQueryService{}, nil, nil, provider, time.Second, nil, nil, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/collection/status", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var got models.CollectionStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !got.Enabled || got.Status != "ok" || got.IntervalSeconds != 1800 || got.LastSuccessfulSyncAt == nil {
		t.Fatalf("unexpected collection status payload: %+v", got)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/collection/status?foo=bar", nil)
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unexpected query param, got %d", badRec.Code)
	}

	// Default router without collection provider returns disabled cleanly.
	disabledRouter := NewRouter(&fakeQueryService{})
	disReq := httptest.NewRequest(http.MethodGet, "/api/v1/collection/status", nil)
	disRec := httptest.NewRecorder()
	disabledRouter.ServeHTTP(disRec, disReq)
	if disRec.Code != http.StatusOK {
		t.Fatalf("expected 200 disabled status, got %d", disRec.Code)
	}
	var disGot models.CollectionStatusResponse
	if err := json.Unmarshal(disRec.Body.Bytes(), &disGot); err != nil {
		t.Fatalf("unmarshal disabled status failed: %v", err)
	}
	if disGot.Enabled || disGot.Status != "disabled" {
		t.Fatalf("expected disabled status, got %+v", disGot)
	}
}
