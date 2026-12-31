package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/config"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
)

const productionCSP = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self' data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type apiErrorResponse struct {
	Error apiErrorBody `json:"error"`
}

type healthResponse struct {
	Status   string `json:"status"`
	Database string `json:"database"`
}

// Handler exposes read-only REST endpoints backed by services.QueryService and optional AnalyticsQueryService and AIService.
type Handler struct {
	svc            services.QueryService
	analytics      services.AnalyticsQueryService
	ai             services.AIService
	collection     services.CollectionStatusProvider
	aiTimeout      time.Duration
	allowedAIHosts map[string]struct{}
}

// NewRouter builds a net/http ServeMux with all read-only Stage 5 API endpoints.
func NewRouter(svc services.QueryService) http.Handler {
	return newRouter(svc, nil, nil, nil, 0, nil, nil, false)
}

// NewRouterWithUI builds a net/http ServeMux with Stage 5 API endpoints plus an
// embedded static UI filesystem (when hasUI is true).
func NewRouterWithUI(svc services.QueryService, uiFS fs.FS, hasUI bool) http.Handler {
	return newRouter(svc, nil, nil, nil, 0, nil, uiFS, hasUI)
}

// NewRouterWithAnalytics builds a net/http ServeMux including Stage 7 ClickHouse analytics endpoints.
func NewRouterWithAnalytics(
	svc services.QueryService,
	analytics services.AnalyticsQueryService,
	uiFS fs.FS,
	hasUI bool,
) http.Handler {
	return newRouter(svc, analytics, nil, nil, 0, nil, uiFS, hasUI)
}

// NewRouterWithAnalyticsAndAI builds a net/http ServeMux including analytics and Ask ThreatScope AI endpoints.
func NewRouterWithAnalyticsAndAI(
	svc services.QueryService,
	analytics services.AnalyticsQueryService,
	ai services.AIService,
	aiTimeout time.Duration,
	allowedAIHosts []string,
	uiFS fs.FS,
	hasUI bool,
) http.Handler {
	return newRouter(svc, analytics, ai, nil, aiTimeout, allowedAIHosts, uiFS, hasUI)
}

// NewRouterWithAnalyticsAIAndCollection builds a net/http ServeMux including analytics,
// Ask ThreatScope AI, and collector synchronization status endpoints.
func NewRouterWithAnalyticsAIAndCollection(
	svc services.QueryService,
	analytics services.AnalyticsQueryService,
	ai services.AIService,
	collection services.CollectionStatusProvider,
	aiTimeout time.Duration,
	allowedAIHosts []string,
	uiFS fs.FS,
	hasUI bool,
) http.Handler {
	return newRouter(svc, analytics, ai, collection, aiTimeout, allowedAIHosts, uiFS, hasUI)
}

func newRouter(
	svc services.QueryService,
	analytics services.AnalyticsQueryService,
	ai services.AIService,
	collection services.CollectionStatusProvider,
	aiTimeout time.Duration,
	allowedAIHosts []string,
	uiFS fs.FS,
	hasUI bool,
) http.Handler {
	if aiTimeout <= 0 {
		aiTimeout = config.DefaultOllamaTimeout
	}
	if len(allowedAIHosts) == 0 {
		allowedAIHosts = config.DeriveAllowedAIHosts(config.DefaultServerAddr, "")
	}
	allowedSet := make(map[string]struct{}, len(allowedAIHosts))
	for _, host := range allowedAIHosts {
		norm := strings.ToLower(strings.TrimSpace(host))
		if norm != "" {
			allowedSet[norm] = struct{}{}
		}
	}

	h := &Handler{
		svc:            svc,
		analytics:      analytics,
		ai:             ai,
		collection:     collection,
		aiTimeout:      aiTimeout,
		allowedAIHosts: allowedSet,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", h.handleHealth)
	mux.HandleFunc("GET /api/v1/collection/status", h.handleCollectionStatus)
	mux.HandleFunc("GET /api/v1/pulses", h.handleListPulses)
	mux.HandleFunc("GET /api/v1/pulses/filters", h.handleGetPulseFilters)
	mux.HandleFunc("GET /api/v1/pulses/{id}", h.handleGetPulse)
	mux.HandleFunc("GET /api/v1/pulses/{id}/related", h.handleGetRelatedPulses)
	mux.HandleFunc("GET /api/v1/pulses/{id}/timeline", h.handleGetPulseTimeline)
	mux.HandleFunc("GET /api/v1/pulses/{id}/indicators", h.handleListPulseIndicators)
	mux.HandleFunc("GET /api/v1/indicators", h.handleLookupIndicator)
	mux.HandleFunc("GET /api/v1/analytics/pulses-over-time", h.handleAnalyticsPulsesOverTime)
	mux.HandleFunc("GET /api/v1/analytics/indicator-types", h.handleAnalyticsBreakdown(services.DefaultAnalyticsTypeLimit, services.MaxAnalyticsTypeLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) ([]models.CategoryCount, error) {
		return a.IndicatorTypes(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/malware-families", h.handleAnalyticsBreakdown(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) ([]models.CategoryCount, error) {
		return a.TopMalwareFamilies(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/countries", h.handleAnalyticsBreakdown(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) ([]models.CategoryCount, error) {
		return a.TopCountries(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/industries", h.handleAnalyticsBreakdown(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) ([]models.CategoryCount, error) {
		return a.TopIndustries(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/cve-trends", h.handleAnalyticsPayload(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) (any, error) {
		return a.CVETrends(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/mitre-attack", h.handleAnalyticsPayload(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) (any, error) {
		return a.AttackAnalytics(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/ioc-activity", h.handleAnalyticsPayload(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) (any, error) {
		return a.IOCActivity(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/analytics/correlations", h.handleAnalyticsPayload(services.DefaultAnalyticsTopLimit, services.MaxAnalyticsTopLimit, func(a services.AnalyticsQueryService, r *http.Request, days, limit int) (any, error) {
		return a.ThreatCorrelation(r.Context(), days, limit)
	}))
	mux.HandleFunc("GET /api/v1/ai/status", h.handleAIStatus)
	mux.HandleFunc("GET /api/v1/ai/traces/{id}", h.handleGetAITrace)
	mux.HandleFunc("POST /api/v1/ai/search-filters", h.handleAISearchFilters)
	mux.HandleFunc("POST /api/v1/ai/explain-pulse", h.handleAIExplainPulse)
	mux.HandleFunc("POST /api/v1/ai/ask", h.handleAIAsk)
	mux.HandleFunc("GET /api/", h.handleNotFound)

	if hasUI && uiFS != nil {
		mux.HandleFunc("GET /", h.handleStaticUI(uiFS))
	} else {
		mux.HandleFunc("GET /", h.handleNotFound)
	}

	return mux
}

func (h *Handler) handleStaticUI(uiFS fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}

		info, err := fs.Stat(uiFS, clean)
		if err != nil || info.IsDir() {
			h.handleNotFound(w, r)
			return
		}

		w.Header().Set("Content-Security-Policy", productionCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.ServeFileFS(w, r, uiFS, clean)
	}
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if err := h.svc.HealthCheck(r.Context()); err != nil {
		log.Printf("Health check failed: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, struct {
			Status   string       `json:"status"`
			Database string       `json:"database"`
			Error    apiErrorBody `json:"error"`
		}{
			Status:   "unhealthy",
			Database: "unavailable",
			Error: apiErrorBody{
				Code:    "service_unavailable",
				Message: "database unavailable",
			},
		})
		return
	}

	writeJSON(w, http.StatusOK, healthResponse{
		Status:   "ok",
		Database: "ok",
	})
}

func (h *Handler) handleCollectionStatus(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if h.collection == nil {
		writeJSON(w, http.StatusOK, models.CollectionStatusResponse{
			Source:  repository.DefaultCheckpointSource,
			Enabled: false,
			Running: false,
			Status:  "disabled",
		})
		return
	}

	status, err := h.collection.GetCollectionStatus(r.Context())
	if err != nil {
		log.Printf("Collection status query failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load collection status")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) handleListPulses(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset, err := parsePaginationParams(
		q,
		"limit",
		"offset",
		"q",
		"tag",
		"country",
		"industry",
		"indicator_type",
		"malware",
		"cve",
		"attack_id",
		"author",
		"modified_from",
		"modified_to",
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	filters, err := parsePulseFilterParams(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	resp, err := h.svc.ListPulses(r.Context(), filters, limit, offset)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGetPulseFilters(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	opts, err := h.svc.GetPulseFilterOptions(r.Context())
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, opts)
}

func (h *Handler) handleGetPulse(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "pulse id is required")
		return
	}

	pulse, err := h.svc.GetPulse(r.Context(), id)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, pulse)
}

func (h *Handler) handleGetRelatedPulses(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "pulse id is required")
		return
	}

	q := r.URL.Query()
	if err := rejectUnknownQueryParams(q, "limit"); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	limit, err := parseIntQueryParam(q, "limit", services.DefaultRelatedPulsesLimit, 1, services.MaxRelatedPulsesLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	resp, err := h.svc.GetRelatedPulses(r.Context(), id, limit)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGetPulseTimeline(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "pulse id is required")
		return
	}

	resp, err := h.svc.GetPulseTimeline(r.Context(), id)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleListPulseIndicators(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "pulse id is required")
		return
	}

	limit, offset, err := parsePaginationParams(r.URL.Query(), "limit", "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	resp, err := h.svc.ListPulseIndicators(r.Context(), id, limit, offset)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleLookupIndicator(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset, err := parsePaginationParams(q, "value", "limit", "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	vals, ok := q["value"]
	if !ok || len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "query parameter 'value' is required")
		return
	}
	if len(vals) > 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "query parameter 'value' must be specified at most once")
		return
	}

	resp, err := h.svc.LookupIndicator(r.Context(), vals[0], limit, offset)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
}

func (h *Handler) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidInput):
		msg := strings.TrimPrefix(err.Error(), services.ErrInvalidInput.Error()+": ")
		writeError(w, http.StatusBadRequest, "bad_request", msg)
	case errors.Is(err, services.ErrAIBusy):
		writeError(w, http.StatusTooManyRequests, "ai_busy", "another AI request is already in progress")
	case errors.Is(err, clients.ErrRetrievalUnavailable):
		log.Printf("Retrieval service unavailable: %v", err)
		writeError(w, http.StatusServiceUnavailable, "retrieval_unavailable", "local retrieval service is unavailable")
	case errors.Is(err, clients.ErrRetrievalTimeout):
		log.Printf("Retrieval request timed out: %v", err)
		writeError(w, http.StatusGatewayTimeout, "retrieval_timeout", "local retrieval request timed out")
	case errors.Is(err, clients.ErrRetrievalBadResponse):
		log.Printf("Retrieval bad response: %v", err)
		writeError(w, http.StatusBadGateway, "retrieval_bad_response", "local retrieval service returned an invalid response")
	case errors.Is(err, services.ErrAIServiceDisabled), errors.Is(err, clients.ErrOllamaUnavailable):
		log.Printf("AI service unavailable: %v", err)
		writeError(w, http.StatusServiceUnavailable, "ai_unavailable", "local Ollama assistant is unavailable")
	case errors.Is(err, clients.ErrOllamaTimeout):
		log.Printf("AI request timed out: %v", err)
		writeError(w, http.StatusGatewayTimeout, "ai_timeout", "AI provider request timed out")
	case errors.Is(err, clients.ErrOllamaBadResponse):
		log.Printf("AI bad response: %v", err)
		writeError(w, http.StatusBadGateway, "ai_bad_response", "AI provider returned an invalid structured response")
	case errors.Is(err, context.Canceled):
		return
	case errors.Is(err, services.ErrAnalyticsUnavailable):
		log.Printf("Analytics query unavailable: %v", err)
		writeError(w, http.StatusServiceUnavailable, "analytics_unavailable", "analytics service unavailable")
	case errors.Is(err, repository.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	default:
		log.Printf("Internal API error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

const maxAIRequestBodyBytes = 16 * 1024

func (h *Handler) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if h.ai == nil {
		writeJSON(w, http.StatusOK, models.AIStatusResponse{
			Configured:     false,
			Providers:      []models.AIProviderOption{},
			TimeoutSeconds: int(h.aiTimeout.Seconds()),
		})
		return
	}
	writeJSON(w, http.StatusOK, h.ai.Status())
}

func (h *Handler) handleGetAITrace(w http.ResponseWriter, r *http.Request) {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "trace id is required")
		return
	}
	cache, ok := h.ai.(services.TraceCacheProvider)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "trace not found")
		return
	}
	trace, found := cache.GetCachedTrace(id)
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "trace not found or expired")
		return
	}
	writeJSON(w, http.StatusOK, trace)
}

func (h *Handler) handleAISearchFilters(w http.ResponseWriter, r *http.Request) {
	if !h.prepareAIPOST(w, r) {
		return
	}
	var req models.AISearchFiltersRequest
	if !decodeStrictJSONBody(w, r, &req) {
		return
	}
	resp, err := h.ai.SuggestPulseFiltersWithProvider(r.Context(), req.Question, req.Provider)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAIExplainPulse(w http.ResponseWriter, r *http.Request) {
	if !h.prepareAIPOST(w, r) {
		return
	}
	var req models.AIExplainPulseRequest
	if !decodeStrictJSONBody(w, r, &req) {
		return
	}
	resp, err := h.ai.ExplainPulseWithProvider(r.Context(), req.PulseID, req.Provider)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAIAsk(w http.ResponseWriter, r *http.Request) {
	if !h.prepareAIPOST(w, r) {
		return
	}
	var req models.AIAskRequest
	if !decodeStrictJSONBody(w, r, &req) {
		return
	}
	resp, err := h.ai.AskQuestion(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) prepareAIPOST(w http.ResponseWriter, r *http.Request) bool {
	if err := rejectAllQueryParams(r.URL.Query()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return false
	}
	if !h.isAllowedAIHostAndOrigin(w, r) {
		return false
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	if h.ai == nil {
		writeError(w, http.StatusServiceUnavailable, "ai_unavailable", "AI assistant is unavailable")
		return false
	}
	// Extend the HTTP write deadline for this AI request so long Ollama inference
	// can exceed SERVER_WRITE_TIMEOUT without loosening normal API timeouts.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(h.aiTimeout + 10*time.Second))
	return true
}

func (h *Handler) isAllowedAIHostAndOrigin(w http.ResponseWriter, r *http.Request) bool {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if host == "" {
		writeError(w, http.StatusForbidden, "forbidden", "missing Host header")
		return false
	}
	if _, ok := h.allowedAIHosts[host]; !ok {
		writeError(w, http.StatusForbidden, "forbidden", "host header not allowed")
		return false
	}

	if fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); strings.EqualFold(fetchSite, "cross-site") {
		writeError(w, http.StatusForbidden, "forbidden", "cross-site AI requests are not allowed")
		return false
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		parsedOrigin, err := url.Parse(origin)
		if err != nil ||
			(parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https") ||
			parsedOrigin.User != nil ||
			(parsedOrigin.Path != "" && parsedOrigin.Path != "/") ||
			parsedOrigin.RawQuery != "" ||
			parsedOrigin.Fragment != "" {
			writeError(w, http.StatusForbidden, "forbidden", "invalid Origin header")
			return false
		}
		originHost := strings.ToLower(strings.TrimSpace(parsedOrigin.Host))
		if _, ok := h.allowedAIHosts[originHost]; !ok || !strings.EqualFold(originHost, host) {
			writeError(w, http.StatusForbidden, "forbidden", "origin header not allowed")
			return false
		}
	}

	return true
}

func decodeStrictJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxAIRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body is too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "request body must be valid JSON")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
		return false
	}
	return true
}

func (h *Handler) handleAnalyticsPulsesOverTime(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if err := rejectUnknownQueryParams(q, "days"); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	days, err := parseIntQueryParam(q, "days", services.DefaultAnalyticsDays, 0, services.MaxAnalyticsDays)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if h.analytics == nil {
		writeError(w, http.StatusServiceUnavailable, "analytics_unavailable", "analytics service unavailable")
		return
	}

	results, err := h.analytics.PulsesOverTime(r.Context(), days)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}

	granularity := "day"
	if days == 0 || days > 90 {
		granularity = "month"
	}

	writeJSON(w, http.StatusOK, struct {
		Results     []models.TimelinePoint `json:"results"`
		Days        int                    `json:"days"`
		Granularity string                 `json:"granularity"`
	}{
		Results:     results,
		Days:        days,
		Granularity: granularity,
	})
}

func (h *Handler) parseAnalyticsWindowParams(
	w http.ResponseWriter,
	r *http.Request,
	defaultLimit int,
	maxLimit int,
) (int, int, bool) {
	q := r.URL.Query()
	if err := rejectUnknownQueryParams(q, "limit", "days"); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return 0, 0, false
	}
	limit, err := parseIntQueryParam(q, "limit", defaultLimit, 1, maxLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return 0, 0, false
	}
	days, err := parseIntQueryParam(q, "days", 0, 0, services.MaxAnalyticsDays)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return 0, 0, false
	}
	if h.analytics == nil {
		writeError(w, http.StatusServiceUnavailable, "analytics_unavailable", "analytics service unavailable")
		return 0, 0, false
	}
	return days, limit, true
}

func (h *Handler) handleAnalyticsPayload(
	defaultLimit int,
	maxLimit int,
	queryFn func(services.AnalyticsQueryService, *http.Request, int, int) (any, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		days, limit, ok := h.parseAnalyticsWindowParams(w, r, defaultLimit, maxLimit)
		if !ok {
			return
		}
		payload, err := queryFn(h.analytics, r, days, limit)
		if err != nil {
			h.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Days  int `json:"days"`
			Limit int `json:"limit"`
			Data  any `json:"data"`
		}{
			Days:  days,
			Limit: limit,
			Data:  payload,
		})
	}
}

func (h *Handler) handleAnalyticsBreakdown(
	defaultLimit int,
	maxLimit int,
	queryFn func(services.AnalyticsQueryService, *http.Request, int, int) ([]models.CategoryCount, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		days, limit, ok := h.parseAnalyticsWindowParams(w, r, defaultLimit, maxLimit)
		if !ok {
			return
		}

		results, err := queryFn(h.analytics, r, days, limit)
		if err != nil {
			h.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Results []models.CategoryCount `json:"results"`
			Limit   int                    `json:"limit"`
			Days    int                    `json:"days"`
		}{
			Results: results,
			Limit:   limit,
			Days:    days,
		})
	}
}

func rejectUnknownQueryParams(q url.Values, allowedKeys ...string) error {
	allowed := make(map[string]struct{}, len(allowedKeys))
	for _, k := range allowedKeys {
		allowed[k] = struct{}{}
	}
	for k := range q {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("unknown query parameter %q", k)
		}
	}
	return nil
}

func parseIntQueryParam(q url.Values, key string, fallback, minVal, maxVal int) (int, error) {
	vals, exists := q[key]
	if !exists {
		return fallback, nil
	}
	if len(vals) != 1 {
		return 0, fmt.Errorf("query parameter %q must be specified at most once", key)
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(vals[0]))
	if err != nil {
		return 0, fmt.Errorf("invalid %q parameter: must be an integer", key)
	}
	if parsed < minVal || parsed > maxVal {
		return 0, fmt.Errorf("%q must be between %d and %d", key, minVal, maxVal)
	}
	return parsed, nil
}

func rejectAllQueryParams(q url.Values) error {
	for k := range q {
		return fmt.Errorf("unexpected query parameter %q", k)
	}
	return nil
}

func parsePulseFilterParams(q url.Values) (models.PulseFilterParams, error) {
	var params models.PulseFilterParams
	var err error

	if params.Search, err = singleQueryValue(q, "q"); err != nil {
		return params, err
	}
	if params.Tag, err = singleQueryValue(q, "tag"); err != nil {
		return params, err
	}
	if params.Country, err = singleQueryValue(q, "country"); err != nil {
		return params, err
	}
	if params.Industry, err = singleQueryValue(q, "industry"); err != nil {
		return params, err
	}
	if params.IndicatorType, err = singleQueryValue(q, "indicator_type"); err != nil {
		return params, err
	}
	if params.Malware, err = singleQueryValue(q, "malware"); err != nil {
		return params, err
	}
	if params.CVE, err = singleQueryValue(q, "cve"); err != nil {
		return params, err
	}
	if params.AttackID, err = singleQueryValue(q, "attack_id"); err != nil {
		return params, err
	}
	if params.Author, err = singleQueryValue(q, "author"); err != nil {
		return params, err
	}

	if rawFrom, err := singleQueryValue(q, "modified_from"); err != nil {
		return params, err
	} else if rawFrom != "" {
		t, err := parseFilterTime(rawFrom, false)
		if err != nil {
			return params, fmt.Errorf("invalid 'modified_from' parameter: %w", err)
		}
		params.ModifiedFrom = &t
	}

	if rawTo, err := singleQueryValue(q, "modified_to"); err != nil {
		return params, err
	} else if rawTo != "" {
		t, err := parseFilterTime(rawTo, true)
		if err != nil {
			return params, fmt.Errorf("invalid 'modified_to' parameter: %w", err)
		}
		params.ModifiedTo = &t
	}

	if params.ModifiedFrom != nil && params.ModifiedTo != nil && params.ModifiedFrom.After(*params.ModifiedTo) {
		return params, errors.New("'modified_from' must be <= 'modified_to'")
	}

	return params, nil
}

func singleQueryValue(q url.Values, key string) (string, error) {
	vals, ok := q[key]
	if !ok {
		return "", nil
	}
	if len(vals) != 1 {
		return "", fmt.Errorf("query parameter %q must be specified at most once", key)
	}
	return strings.TrimSpace(vals[0]), nil
}

func parseFilterTime(raw string, endOfDay bool) (time.Time, error) {
	if d, err := time.Parse("2006-01-02", raw); err == nil {
		utc := d.UTC()
		if endOfDay {
			return utc.Add(24*time.Hour - time.Microsecond), nil
		}
		return utc, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("expected YYYY-MM-DD or RFC3339 timestamp")
}

func parsePaginationParams(q url.Values, allowedKeys ...string) (limit int, offset int, err error) {
	allowed := make(map[string]struct{}, len(allowedKeys))
	for _, k := range allowedKeys {
		allowed[k] = struct{}{}
	}
	for k := range q {
		if _, ok := allowed[k]; !ok {
			return 0, 0, fmt.Errorf("unknown query parameter %q", k)
		}
	}

	limit = services.DefaultQueryLimit
	if vals, exists := q["limit"]; exists {
		if len(vals) != 1 {
			return 0, 0, errors.New("query parameter 'limit' must be specified at most once")
		}
		parsed, convErr := strconv.Atoi(strings.TrimSpace(vals[0]))
		if convErr != nil {
			return 0, 0, fmt.Errorf("invalid 'limit' parameter: must be an integer")
		}
		if parsed < 1 || parsed > services.MaxQueryLimit {
			return 0, 0, fmt.Errorf("'limit' must be between 1 and %d", services.MaxQueryLimit)
		}
		limit = parsed
	}

	offset = 0
	if vals, exists := q["offset"]; exists {
		if len(vals) != 1 {
			return 0, 0, errors.New("query parameter 'offset' must be specified at most once")
		}
		parsed, convErr := strconv.Atoi(strings.TrimSpace(vals[0]))
		if convErr != nil {
			return 0, 0, fmt.Errorf("invalid 'offset' parameter: must be an integer")
		}
		if parsed < 0 {
			return 0, 0, errors.New("'offset' must be >= 0")
		}
		offset = parsed
	}

	return limit, offset, nil
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiErrorResponse{
		Error: apiErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("Failed to encode HTTP JSON response: %v", err)
	}
}
