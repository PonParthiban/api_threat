package models

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// PulseEventCreated is emitted when a pulse row is newly inserted.
	PulseEventCreated = "pulse.created"
	// PulseEventUpdated is emitted when an existing pulse row changes (metadata, modified timestamp, or indicators).
	PulseEventUpdated = "pulse.updated"
)

// PulseEventPayload is the compact JSON envelope published to Redpanda for each pulse change.
// It carries identifiers, event type, timestamps, and counts rather than the full indicator array.
type PulseEventPayload struct {
	EventID          string  `json:"event_id"`
	EventType        string  `json:"event_type"`
	PulseID          string  `json:"pulse_id"`
	OccurredAt       string  `json:"occurred_at"`
	PulseModified    *string `json:"pulse_modified,omitempty"`
	IndicatorCount   int     `json:"indicator_count"`
	IndicatorsPruned int64   `json:"indicators_pruned,omitempty"`
}

// OutboxEvent represents a persisted transactional outbox record awaiting broker acknowledgement.
type OutboxEvent struct {
	ID            int64
	EventID       string
	PulseID       string
	EventType     string
	Payload       []byte
	CreatedAt     time.Time
	SentAt        *time.Time
	Attempts      int
	LastError     string
	NextAttemptAt time.Time
}

// NewEventID generates a globally unique UUIDv4 identifier for at-least-once event deduplication.
func NewEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate event id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// MarshalPulseEventPayload builds a compact JSON payload describing a pulse creation or update event.
func MarshalPulseEventPayload(
	eventID string,
	eventType string,
	pulse Pulse,
	occurredAt time.Time,
	indicatorCount int,
	indicatorsPruned int64,
) ([]byte, error) {
	var modified *string
	if m := strings.TrimSpace(pulse.Modified); m != "" {
		modified = &m
	}

	envelope := PulseEventPayload{
		EventID:          eventID,
		EventType:        eventType,
		PulseID:          pulse.ID,
		OccurredAt:       occurredAt.UTC().Format(time.RFC3339Nano),
		PulseModified:    modified,
		IndicatorCount:   indicatorCount,
		IndicatorsPruned: indicatorsPruned,
	}

	raw, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("marshal pulse event payload: %w", err)
	}
	return raw, nil
}
