package kafka

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"alienvault-collector/internal/models"

	"github.com/twmb/franz-go/pkg/kgo"
)

const (
	defaultProduceRetries = 2
	defaultConnIdle       = 20 * time.Second
)

// EventPublisher publishes persisted outbox events to a Kafka-compatible broker synchronously.
type EventPublisher interface {
	Publish(ctx context.Context, event models.OutboxEvent) error
	Close()
}

// Producer wraps a franz-go client to synchronously publish outbox events with broker acks.
type Producer struct {
	client *kgo.Client
	topic  string
}

var _ EventPublisher = (*Producer)(nil)

// NewProducer constructs a synchronous, idempotent Kafka/Redpanda producer.
func NewProducer(brokers []string, topic string, extraOpts ...kgo.Opt) (*Producer, error) {
	cleaned := make([]string, 0, len(brokers))
	for _, b := range brokers {
		if trimmed := strings.TrimSpace(b); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, errors.New("at least one Kafka broker address is required")
	}

	topic = strings.TrimSpace(topic)
	if topic == "" {
		return nil, errors.New("Kafka topic must not be empty")
	}

	opts := []kgo.Opt{
		kgo.SeedBrokers(cleaned...),
		kgo.DefaultProduceTopic(topic),
		kgo.AllowAutoTopicCreation(),
		kgo.RecordRetries(defaultProduceRetries),
		kgo.ConnIdleTimeout(defaultConnIdle),
	}
	opts = append(opts, extraOpts...)

	client, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("create Kafka producer client: %w", err)
	}

	return &Producer{
		client: client,
		topic:  topic,
	}, nil
}

// BuildRecord constructs a Kafka record keyed by PulseID with deduplication and event headers.
func BuildRecord(topic string, event models.OutboxEvent) (*kgo.Record, error) {
	if strings.TrimSpace(event.PulseID) == "" {
		return nil, errors.New("outbox event pulse_id must not be empty")
	}
	if strings.TrimSpace(event.EventID) == "" {
		return nil, errors.New("outbox event event_id must not be empty")
	}
	if strings.TrimSpace(event.EventType) == "" {
		return nil, errors.New("outbox event event_type must not be empty")
	}

	return &kgo.Record{
		Topic: topic,
		Key:   []byte(event.PulseID),
		Value: event.Payload,
		Headers: []kgo.RecordHeader{
			{Key: "event_id", Value: []byte(event.EventID)},
			{Key: "event_type", Value: []byte(event.EventType)},
			{Key: "pulse_id", Value: []byte(event.PulseID)},
		},
	}, nil
}

// Publish synchronously sends one outbox event and returns nil only after the broker acknowledges it.
func (p *Producer) Publish(ctx context.Context, event models.OutboxEvent) error {
	if p == nil || p.client == nil {
		return errors.New("Kafka producer is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	record, err := BuildRecord(p.topic, event)
	if err != nil {
		return err
	}

	results := p.client.ProduceSync(ctx, record)
	if err := results.FirstErr(); err != nil {
		return fmt.Errorf("publish event %s for pulse %s: %w", event.EventID, event.PulseID, err)
	}
	return nil
}

// Close flushes pending network buffers and closes the underlying Kafka client.
func (p *Producer) Close() {
	if p != nil && p.client != nil {
		p.client.Close()
	}
}
