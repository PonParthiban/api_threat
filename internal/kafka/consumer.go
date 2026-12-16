package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"alienvault-collector/internal/models"

	"github.com/twmb/franz-go/pkg/kgo"
)

const defaultConsumeFetchMaxWait = 2 * time.Second

// ConsumerBatch pairs raw Kafka records with deduplicated PulseIDs extracted from them.
type ConsumerBatch struct {
	Records  []*kgo.Record
	PulseIDs []string
}

// BatchConsumer abstracts polling Kafka records and committing offsets strictly after processing.
type BatchConsumer interface {
	PollBatch(ctx context.Context, maxRecords int) (ConsumerBatch, error)
	CommitBatch(ctx context.Context, records []*kgo.Record) error
	Close()
}

// AnalyticsConsumer is a single manual-commit franz-go consumer group client.
type AnalyticsConsumer struct {
	client *kgo.Client
}

var _ BatchConsumer = (*AnalyticsConsumer)(nil)

// NewAnalyticsConsumer creates a manual-commit Kafka consumer reading topic from brokers.
func NewAnalyticsConsumer(brokers []string, topic, group string, extraOpts ...kgo.Opt) (*AnalyticsConsumer, error) {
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
	group = strings.TrimSpace(group)
	if group == "" {
		return nil, errors.New("Kafka consumer group must not be empty")
	}

	opts := []kgo.Opt{
		kgo.SeedBrokers(cleaned...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic),
		kgo.DisableAutoCommit(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.FetchMaxWait(defaultConsumeFetchMaxWait),
	}
	opts = append(opts, extraOpts...)

	client, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("create Kafka analytics consumer: %w", err)
	}

	return &AnalyticsConsumer{client: client}, nil
}

// PollBatch fetches up to maxRecords from Kafka without committing offsets.
func (c *AnalyticsConsumer) PollBatch(ctx context.Context, maxRecords int) (ConsumerBatch, error) {
	if c == nil || c.client == nil {
		return ConsumerBatch{}, errors.New("Kafka consumer is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxRecords <= 0 {
		maxRecords = 50
	}

	fetches := c.client.PollRecords(ctx, maxRecords)
	if errs := fetches.Errors(); len(errs) > 0 {
		joined := make([]error, 0, len(errs))
		for _, fe := range errs {
			if errors.Is(fe.Err, context.Canceled) || errors.Is(fe.Err, context.DeadlineExceeded) {
				joined = append(joined, fe.Err)
			} else {
				joined = append(joined, fmt.Errorf("fetch topic %s partition %d: %w", fe.Topic, fe.Partition, fe.Err))
			}
		}
		if len(fetches.Records()) == 0 {
			return ConsumerBatch{}, errors.Join(joined...)
		}
	}

	records := fetches.Records()
	pulseIDs := ExtractPulseIDs(records)
	return ConsumerBatch{
		Records:  records,
		PulseIDs: pulseIDs,
	}, nil
}

// CommitBatch synchronously commits Kafka offsets for records.
func (c *AnalyticsConsumer) CommitBatch(ctx context.Context, records []*kgo.Record) error {
	if c == nil || c.client == nil {
		return errors.New("Kafka consumer is not initialized")
	}
	if len(records) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := c.client.CommitRecords(ctx, records...); err != nil {
		return fmt.Errorf("commit Kafka offsets (%d records): %w", len(records), err)
	}
	return nil
}

// Close closes the underlying Kafka consumer client cleanly.
func (c *AnalyticsConsumer) Close() {
	if c != nil && c.client != nil {
		c.client.Close()
	}
}

// ExtractPulseIDs collects unique non-empty pulse IDs from a slice of Kafka records while preserving order.
func ExtractPulseIDs(records []*kgo.Record) []string {
	seen := make(map[string]struct{}, len(records))
	ids := make([]string, 0, len(records))

	for _, rec := range records {
		pulseID := extractRecordPulseID(rec)
		if pulseID == "" {
			continue
		}
		if _, exists := seen[pulseID]; exists {
			continue
		}
		seen[pulseID] = struct{}{}
		ids = append(ids, pulseID)
	}
	return ids
}

func extractRecordPulseID(rec *kgo.Record) string {
	if rec == nil {
		return ""
	}
	if len(rec.Value) > 0 {
		var envelope models.PulseEventPayload
		if err := json.Unmarshal(rec.Value, &envelope); err == nil && strings.TrimSpace(envelope.PulseID) != "" {
			return strings.TrimSpace(envelope.PulseID)
		}
	}
	for _, h := range rec.Headers {
		if h.Key == "pulse_id" && len(h.Value) > 0 {
			if trimmed := strings.TrimSpace(string(h.Value)); trimmed != "" {
				return trimmed
			}
		}
	}
	if len(rec.Key) > 0 {
		return strings.TrimSpace(string(rec.Key))
	}
	return ""
}
