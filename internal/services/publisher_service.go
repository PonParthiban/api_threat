package services

import (
	"context"
	"errors"
	"log"
	"time"

	"alienvault-collector/internal/kafka"
	"alienvault-collector/internal/repository"
)

const (
	defaultPublishPollInterval = 2 * time.Second
	defaultPublishBatchSize    = 50
	defaultPublishSendTimeout  = 10 * time.Second
	defaultPublishBaseBackoff  = 2 * time.Second
	defaultPublishMaxBackoff   = 1 * time.Minute
	outboxMarkTimeout          = 5 * time.Second
)

// PublisherOptions controls polling, batching, timeouts, and retry backoff for PublisherService.
type PublisherOptions struct {
	PollInterval time.Duration
	BatchSize    int
	SendTimeout  time.Duration
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
	Now          func() time.Time
}

// PublishSummary captures counts from one PublishPendingOnce pass.
type PublishSummary struct {
	Fetched          int
	Published        int
	Failed           int
	SkippedSamePulse int
	MarkFailed       int
}

// PublisherService polls the transactional outbox, publishes events synchronously to Redpanda,
// and marks rows sent only after broker acknowledgement.
type PublisherService struct {
	repo      repository.OutboxRepository
	publisher kafka.EventPublisher
	opts      PublisherOptions
}

// NewPublisherService constructs a PublisherService with validated defaults.
func NewPublisherService(
	repo repository.OutboxRepository,
	publisher kafka.EventPublisher,
	opts PublisherOptions,
) *PublisherService {
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPublishPollInterval
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultPublishBatchSize
	}
	if opts.SendTimeout <= 0 {
		opts.SendTimeout = defaultPublishSendTimeout
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = defaultPublishBaseBackoff
	}
	if opts.MaxBackoff <= 0 || opts.MaxBackoff < opts.BaseBackoff {
		opts.MaxBackoff = defaultPublishMaxBackoff
		if opts.MaxBackoff < opts.BaseBackoff {
			opts.MaxBackoff = opts.BaseBackoff
		}
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}

	return &PublisherService{
		repo:      repo,
		publisher: publisher,
		opts:      opts,
	}
}

// PublishPendingOnce fetches due head-of-line outbox events, publishes them sequentially,
// and persists sent/failure states while preserving strict per-pulse ordering.
func (s *PublisherService) PublishPendingOnce(ctx context.Context) (PublishSummary, error) {
	var summary PublishSummary
	if s == nil || s.repo == nil || s.publisher == nil {
		return summary, errors.New("publisher service dependencies are nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	events, err := s.repo.FetchDueOutboxEvents(ctx, s.opts.BatchSize)
	if err != nil {
		return summary, err
	}
	summary.Fetched = len(events)
	if len(events) == 0 {
		return summary, nil
	}

	failedPulses := make(map[string]struct{})
	var errs []error

	for _, ev := range events {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if _, blocked := failedPulses[ev.PulseID]; blocked {
			summary.SkippedSamePulse++
			continue
		}

		sendCtx, cancelSend := context.WithTimeout(ctx, s.opts.SendTimeout)
		pubErr := s.publisher.Publish(sendCtx, ev)
		cancelSend()

		if pubErr != nil {
			failedPulses[ev.PulseID] = struct{}{}

			// Stop cleanly without burning a retry attempt if the process context was canceled.
			if ctx.Err() != nil {
				errs = append(errs, ctx.Err())
				break
			}

			summary.Failed++
			errs = append(errs, pubErr)

			nextAt := s.opts.Now().Add(retryDelay(s.opts.BaseBackoff, s.opts.MaxBackoff, ev.Attempts))
			markCtx, cancelMark := context.WithTimeout(context.WithoutCancel(ctx), outboxMarkTimeout)
			markErr := s.repo.MarkOutboxEventFailed(markCtx, ev.ID, pubErr.Error(), nextAt)
			cancelMark()
			if markErr != nil {
				summary.MarkFailed++
				errs = append(errs, markErr)
			}
			continue
		}

		// Broker acknowledged delivery: now persist sent_at. If this update fails,
		// sent_at remains NULL so a subsequent pass retries at-least-once with the same event_id.
		markCtx, cancelMark := context.WithTimeout(context.WithoutCancel(ctx), outboxMarkTimeout)
		markErr := s.repo.MarkOutboxEventSent(markCtx, ev.ID)
		cancelMark()
		if markErr != nil {
			summary.MarkFailed++
			failedPulses[ev.PulseID] = struct{}{}
			errs = append(errs, markErr)
			continue
		}

		summary.Published++
	}

	return summary, errors.Join(errs...)
}

// Run polls and publishes outbox events continuously until ctx is canceled.
func (s *PublisherService) Run(ctx context.Context) error {
	if s == nil || s.repo == nil || s.publisher == nil {
		return errors.New("publisher service dependencies are nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		if ctx.Err() != nil {
			return nil
		}

		summary, err := s.PublishPendingOnce(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Printf(
				"Outbox publish pass completed with errors (fetched=%d published=%d failed=%d): %v",
				summary.Fetched,
				summary.Published,
				summary.Failed,
				err,
			)
		} else if summary.Published > 0 {
			log.Printf("Published %d pulse event(s) to Redpanda", summary.Published)
		}

		if ctx.Err() != nil {
			return nil
		}

		// Drain immediately when a full batch succeeded; otherwise sleep PollInterval.
		if summary.Fetched == s.opts.BatchSize && summary.Published == s.opts.BatchSize {
			continue
		}

		timer := time.NewTimer(s.opts.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func retryDelay(base, maxDelay time.Duration, attempts int) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempts < 0 {
		attempts = 0
	}
	delay := base
	for i := 0; i < attempts; i++ {
		if delay >= maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	if delay > maxDelay {
		return maxDelay
	}
	return delay
}
