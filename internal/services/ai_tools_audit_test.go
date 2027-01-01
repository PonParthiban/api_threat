package services

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

type failingToolQueryService struct {
	mockToolQueryService
	getPulseErr error
	countErr    error
	hugePulse   models.PulseRecord
}

func (f *failingToolQueryService) GetPulse(ctx context.Context, id string) (models.PulseRecord, error) {
	if f.getPulseErr != nil {
		return models.PulseRecord{}, f.getPulseErr
	}
	return f.hugePulse, nil
}

func (f *failingToolQueryService) ListPulseIndicators(ctx context.Context, pulseID string, limit, offset int) (models.PaginatedIndicators, error) {
	return models.PaginatedIndicators{PulseID: pulseID, Results: []models.IndicatorRecord{}}, nil
}

func (f *failingToolQueryService) CountPulses(ctx context.Context, filters models.PulseFilterParams) (int, error) {
	if f.countErr != nil {
		return 0, f.countErr
	}
	return 0, nil
}

func TestToolExecutor_SecurityAudit_OversizedErrorsAndRedaction(t *testing.T) {
	hugeTags := make([]string, 800)
	for i := range hugeTags {
		hugeTags[i] = strings.Repeat("tagval-", 5)
	}
	qs := &failingToolQueryService{
		hugePulse: models.PulseRecord{
			ID:          "huge-pulse",
			Name:        "Oversized Pulse",
			Description: strings.Repeat("A", 5000),
			Tags:        hugeTags,
		},
	}
	reg := NewThreatScopeToolRegistry(qs, nil, nil, nil, time.Second)
	exec := NewToolExecutor(reg)

	// H. Oversized tool arguments rejected cleanly.
	bigArgs := json.RawMessage(`{"q":"` + strings.Repeat("x", MaxToolArgsBytes+10) + `"}`)
	if out := exec.Execute(context.Background(), 1, ToolCountPulses, bigArgs); !strings.Contains(out.BlockedReason, "byte limit") {
		t.Fatalf("expected oversized args blocked, got %+v", out)
	}

	// I. Oversized tool response stays VALID JSON with truncated=true.
	overOut := exec.Execute(context.Background(), 1, ToolGetPulseDetails, json.RawMessage(`{"pulse_id":"huge-pulse"}`))
	var parsed map[string]any
	if err := json.Unmarshal([]byte(overOut.JSON), &parsed); err != nil {
		t.Fatalf("expected valid JSON even when truncated, got error %v on: %s", err, overOut.JSON[:minInt(len(overOut.JSON), 200)])
	}
	if truncated, _ := parsed["truncated"].(bool); !truncated {
		t.Fatalf("expected truncated=true flag when tool response exceeds %d bytes (got bytes=%d)", MaxToolResultBytes, overOut.ResultBytes)
	}

	// F. Malformed CVE and ATT&CK IDs rejected.
	if out := exec.Execute(context.Background(), 1, ToolCountPulses, json.RawMessage(`{"cve":"CVE-BAD"}`)); !strings.Contains(out.Error, "invalid CVE") {
		t.Fatalf("expected invalid CVE rejected, got %+v", out)
	}
	if out := exec.Execute(context.Background(), 1, ToolCountPulses, json.RawMessage(`{"attack_id":"X9999"}`)); !strings.Contains(out.Error, "invalid ATT&CK") {
		t.Fatalf("expected invalid ATT&CK rejected, got %+v", out)
	}

	// M. Missing DB record returns safe non-leaking message.
	qs.getPulseErr = repository.ErrNotFound
	exec2 := NewToolExecutor(reg)
	missOut := exec2.Execute(context.Background(), 1, ToolGetPulseDetails, json.RawMessage(`{"pulse_id":"nonexistent-id"}`))
	if missOut.Error != "requested record not found" {
		t.Fatalf("expected safe not-found error, got %+v", missOut)
	}

	// N. Raw DB connection error must NOT leak credentials/internal DSNs.
	qs.countErr = errors.New("pq: password authentication failed for postgres://user:SECRET_PASS@db:5432/prod")
	failOut := exec2.Execute(context.Background(), 2, ToolCountPulses, json.RawMessage(`{"country":"India"}`))
	if strings.Contains(failOut.Error, "SECRET_PASS") || strings.Contains(failOut.Error, "postgres://") {
		t.Fatalf("tool error leaked sensitive DB internals: %q", failOut.Error)
	}
	if failOut.Error != "database or service query failed" {
		t.Fatalf("expected generic redacted DB error, got %q", failOut.Error)
	}
}
