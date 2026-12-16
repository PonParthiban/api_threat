package kafka

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"alienvault-collector/internal/models"

	"github.com/twmb/franz-go/pkg/kgo"
)

func TestNewProducer_Validation(t *testing.T) {
	if _, err := NewProducer(nil, "otx.pulses.events"); err == nil {
		t.Fatal("expected error for empty brokers")
	}
	if _, err := NewProducer([]string{"127.0.0.1:9092"}, "  "); err == nil {
		t.Fatal("expected error for empty topic")
	}
}

func TestBuildRecord_KeyHeadersAndCompactPayload(t *testing.T) {
	payload, err := models.MarshalPulseEventPayload(
		"evt-123",
		models.PulseEventCreated,
		models.Pulse{ID: "pulse-abc", Modified: "2026-01-02T03:04:05Z"},
		time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		42,
		0,
	)
	if err != nil {
		t.Fatalf("MarshalPulseEventPayload failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("unmarshal payload failed: %v", err)
	}
	if _, hasIndicators := decoded["indicators"]; hasIndicators {
		t.Fatalf("expected compact event payload without indicators list, got %s", string(payload))
	}

	rec, err := BuildRecord("otx.pulses.events", models.OutboxEvent{
		ID:        7,
		EventID:   "evt-123",
		PulseID:   "pulse-abc",
		EventType: models.PulseEventCreated,
		Payload:   payload,
	})
	if err != nil {
		t.Fatalf("BuildRecord failed: %v", err)
	}
	if rec.Topic != "otx.pulses.events" {
		t.Fatalf("unexpected topic: %q", rec.Topic)
	}
	if string(rec.Key) != "pulse-abc" {
		t.Fatalf("expected record key pulse-abc, got %q", string(rec.Key))
	}
	headers := make(map[string]string, len(rec.Headers))
	for _, h := range rec.Headers {
		headers[h.Key] = string(h.Value)
	}
	if headers["event_id"] != "evt-123" || headers["event_type"] != models.PulseEventCreated || headers["pulse_id"] != "pulse-abc" {
		t.Fatalf("unexpected headers: %+v", headers)
	}
}

func TestProducer_Publish_BrokerDownReturnsError(t *testing.T) {
	// Claim an ephemeral port and close it immediately so no broker listens there.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port failed: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	producer, err := NewProducer([]string{closedAddr}, "otx.pulses.events")
	if err != nil {
		t.Fatalf("NewProducer failed: %v", err)
	}
	defer producer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err = producer.Publish(ctx, models.OutboxEvent{
		ID:        1,
		EventID:   "evt-down-1",
		PulseID:   "pulse-1",
		EventType: models.PulseEventCreated,
		Payload:   []byte(`{"event_id":"evt-down-1"}`),
	})
	if err == nil {
		t.Fatal("expected Publish to return an error when broker is unreachable")
	}
	if !strings.Contains(err.Error(), "evt-down-1") {
		t.Fatalf("expected error referencing event_id, got %v", err)
	}
}

func TestNewAnalyticsConsumer_ValidationAndExtractPulseIDs(t *testing.T) {
	if _, err := NewAnalyticsConsumer(nil, "otx.pulses.events", "g1"); err == nil {
		t.Fatal("expected error for missing brokers")
	}
	if _, err := NewAnalyticsConsumer([]string{"127.0.0.1:9092"}, "", "g1"); err == nil {
		t.Fatal("expected error for missing topic")
	}
	if _, err := NewAnalyticsConsumer([]string{"127.0.0.1:9092"}, "otx.pulses.events", ""); err == nil {
		t.Fatal("expected error for missing consumer group")
	}

	recs := []*kgo.Record{
		{Key: []byte("k1"), Value: []byte(`{"pulse_id":"p-json"}`)},
		{Key: []byte("k2"), Headers: []kgo.RecordHeader{{Key: "pulse_id", Value: []byte("p-header")}}},
		{Key: []byte("p-key"), Value: []byte("invalid-json")},
		{Key: []byte("k4"), Value: []byte(`{"pulse_id":"p-json"}`)}, // duplicate pulse ID
	}
	ids := ExtractPulseIDs(recs)
	if len(ids) != 3 || ids[0] != "p-json" || ids[1] != "p-header" || ids[2] != "p-key" {
		t.Fatalf("unexpected extracted pulse IDs: %v", ids)
	}
}
