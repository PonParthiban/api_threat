package services

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"alienvault-collector/internal/models"
)

type fakeOutboxRepo struct {
	events      map[int64]*models.OutboxEvent
	nowFn       func() time.Time
	markSentErr error
}

func newFakeOutboxRepo(nowFn func() time.Time, initial ...models.OutboxEvent) *fakeOutboxRepo {
	m := make(map[int64]*models.OutboxEvent, len(initial))
	for i := range initial {
		ev := initial[i]
		m[ev.ID] = &ev
	}
	return &fakeOutboxRepo{events: m, nowFn: nowFn}
}

func (f *fakeOutboxRepo) FetchDueOutboxEvents(ctx context.Context, limit int) ([]models.OutboxEvent, error) {
	now := f.nowFn()
	ordered := make([]*models.OutboxEvent, 0, len(f.events))
	for _, ev := range f.events {
		ordered = append(ordered, ev)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })

	earliestUnsentByPulse := make(map[string]int64)
	for _, ev := range ordered {
		if ev.SentAt != nil {
			continue
		}
		if _, exists := earliestUnsentByPulse[ev.PulseID]; !exists {
			earliestUnsentByPulse[ev.PulseID] = ev.ID
		}
	}

	due := make([]models.OutboxEvent, 0, limit)
	for _, ev := range ordered {
		if ev.SentAt != nil || ev.NextAttemptAt.After(now) {
			continue
		}
		if earliestUnsentByPulse[ev.PulseID] != ev.ID {
			continue
		}
		due = append(due, *ev)
		if len(due) >= limit {
			break
		}
	}
	return due, nil
}

func (f *fakeOutboxRepo) MarkOutboxEventSent(ctx context.Context, id int64) error {
	if f.markSentErr != nil {
		return f.markSentErr
	}
	ev, ok := f.events[id]
	if !ok {
		return nil
	}
	ts := f.nowFn()
	ev.SentAt = &ts
	ev.Attempts++
	ev.LastError = ""
	return nil
}

func (f *fakeOutboxRepo) MarkOutboxEventFailed(ctx context.Context, id int64, errMsg string, nextAttemptAt time.Time) error {
	ev, ok := f.events[id]
	if !ok {
		return nil
	}
	ev.Attempts++
	ev.LastError = errMsg
	ev.NextAttemptAt = nextAttemptAt
	return nil
}

type deliveredMsg struct {
	Key     string
	EventID string
}

type fakeEventPublisher struct {
	publishFn func(ctx context.Context, event models.OutboxEvent) error
	delivered []deliveredMsg
}

func (f *fakeEventPublisher) Publish(ctx context.Context, event models.OutboxEvent) error {
	if f.publishFn != nil {
		if err := f.publishFn(ctx, event); err != nil {
			return err
		}
	}
	f.delivered = append(f.delivered, deliveredMsg{Key: event.PulseID, EventID: event.EventID})
	return nil
}

func (f *fakeEventPublisher) Close() {}

func TestPublisherService_BrokerDownRetryAndPerPulseOrdering(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	repo := newFakeOutboxRepo(
		nowFn,
		models.OutboxEvent{ID: 1, EventID: "evt-a1", PulseID: "pulse-A", EventType: models.PulseEventCreated, NextAttemptAt: now},
		models.OutboxEvent{ID: 2, EventID: "evt-a2", PulseID: "pulse-A", EventType: models.PulseEventUpdated, NextAttemptAt: now},
		models.OutboxEvent{ID: 3, EventID: "evt-b1", PulseID: "pulse-B", EventType: models.PulseEventCreated, NextAttemptAt: now},
	)

	brokerDown := true
	pub := &fakeEventPublisher{
		publishFn: func(ctx context.Context, event models.OutboxEvent) error {
			if brokerDown && event.PulseID == "pulse-A" {
				return errors.New("connection refused")
			}
			return nil
		},
	}

	svc := NewPublisherService(repo, pub, PublisherOptions{
		PollInterval: 2 * time.Second,
		BatchSize:    10,
		SendTimeout:  2 * time.Second,
		BaseBackoff:  5 * time.Second,
		MaxBackoff:   30 * time.Second,
		Now:          nowFn,
	})

	// Pass 1: pulse-A event 1 fails; pulse-A event 2 is held back; pulse-B delivers cleanly.
	sum1, err1 := svc.PublishPendingOnce(context.Background())
	if err1 == nil {
		t.Fatal("expected error from pulse-A broker failure")
	}
	if sum1.Fetched != 2 || sum1.Published != 1 || sum1.Failed != 1 {
		t.Fatalf("unexpected pass 1 summary: %+v", sum1)
	}
	if repo.events[1].SentAt != nil || repo.events[1].Attempts != 1 || repo.events[1].LastError == "" {
		t.Fatalf("expected evt-a1 to remain unsent with attempts=1, got %+v", repo.events[1])
	}
	if !repo.events[1].NextAttemptAt.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("expected 5s backoff on evt-a1, got %s", repo.events[1].NextAttemptAt)
	}
	if repo.events[2].SentAt != nil {
		t.Fatal("evt-a2 must NOT be sent before evt-a1")
	}
	if repo.events[3].SentAt == nil {
		t.Fatal("expected evt-b1 to be marked sent independently")
	}

	// Pass 2 (2s later, before 5s backoff): evt-a1 still in backoff AND evt-a2 still held back!
	now = now.Add(2 * time.Second)
	sum2, err2 := svc.PublishPendingOnce(context.Background())
	if err2 != nil {
		t.Fatalf("expected nil error while waiting on backoff, got %v", err2)
	}
	if sum2.Fetched != 0 {
		t.Fatalf("expected 0 due events during backoff (evt-a2 must stay ordered behind evt-a1), got %+v", sum2)
	}

	// Pass 3 (broker recovers and backoff expires): evt-a1 sends with same event_id, then Pass 4 sends evt-a2.
	brokerDown = false
	now = now.Add(4 * time.Second)
	sum3, err3 := svc.PublishPendingOnce(context.Background())
	if err3 != nil || sum3.Published != 1 {
		t.Fatalf("expected evt-a1 retry to succeed, sum=%+v err=%v", sum3, err3)
	}
	sum4, err4 := svc.PublishPendingOnce(context.Background())
	if err4 != nil || sum4.Published != 1 {
		t.Fatalf("expected evt-a2 to succeed after evt-a1, sum=%+v err=%v", sum4, err4)
	}

	want := []deliveredMsg{
		{Key: "pulse-B", EventID: "evt-b1"},
		{Key: "pulse-A", EventID: "evt-a1"},
		{Key: "pulse-A", EventID: "evt-a2"},
	}
	if len(pub.delivered) != len(want) {
		t.Fatalf("expected %v delivered, got %v", want, pub.delivered)
	}
	for i := range want {
		if pub.delivered[i] != want[i] {
			t.Fatalf("delivery %d = %+v, want %+v", i, pub.delivered[i], want[i])
		}
	}
}

func TestPublisherService_DuplicateDeliveryWhenMarkSentFails(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	repo := newFakeOutboxRepo(
		nowFn,
		models.OutboxEvent{ID: 10, EventID: "evt-unique-10", PulseID: "pulse-X", EventType: models.PulseEventCreated, NextAttemptAt: now},
	)
	repo.markSentErr = errors.New("temporary DB error on MarkOutboxEventSent")

	pub := &fakeEventPublisher{}
	svc := NewPublisherService(repo, pub, PublisherOptions{Now: nowFn})

	// Pass 1: broker ACKs delivery, but MarkOutboxEventSent fails -> sent_at stays nil.
	sum1, err1 := svc.PublishPendingOnce(context.Background())
	if err1 == nil || sum1.MarkFailed != 1 || sum1.Published != 0 {
		t.Fatalf("expected mark failure accounting, sum=%+v err=%v", sum1, err1)
	}
	if repo.events[10].SentAt != nil {
		t.Fatal("sent_at must remain nil when MarkOutboxEventSent fails")
	}

	// Pass 2: DB recovers -> publisher retries at-least-once with the SAME event_id and pulse_id key!
	repo.markSentErr = nil
	sum2, err2 := svc.PublishPendingOnce(context.Background())
	if err2 != nil || sum2.Published != 1 {
		t.Fatalf("expected duplicate delivery pass to mark sent, sum=%+v err=%v", sum2, err2)
	}
	if len(pub.delivered) != 2 {
		t.Fatalf("expected 2 deliveries (initial + at-least-once retry), got %d", len(pub.delivered))
	}
	if pub.delivered[0] != (deliveredMsg{Key: "pulse-X", EventID: "evt-unique-10"}) ||
		pub.delivered[1] != (deliveredMsg{Key: "pulse-X", EventID: "evt-unique-10"}) {
		t.Fatalf("expected identical event_id and key on duplicate delivery, got %+v", pub.delivered)
	}
	if repo.events[10].SentAt == nil {
		t.Fatal("expected sent_at to be set after final acknowledgement")
	}

	// Pass 3: nothing left to deliver.
	sum3, err3 := svc.PublishPendingOnce(context.Background())
	if err3 != nil || sum3.Fetched != 0 {
		t.Fatalf("expected no remaining due events, sum=%+v err=%v", sum3, err3)
	}
}

func TestPublisherService_CancelDoesNotBurnRetry(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	repo := newFakeOutboxRepo(
		nowFn,
		models.OutboxEvent{ID: 1, EventID: "evt-1", PulseID: "pulse-1", EventType: models.PulseEventCreated, NextAttemptAt: now},
	)

	ctx, cancel := context.WithCancel(context.Background())
	pub := &fakeEventPublisher{
		publishFn: func(pctx context.Context, event models.OutboxEvent) error {
			cancel()
			return context.Canceled
		},
	}

	svc := NewPublisherService(repo, pub, PublisherOptions{Now: nowFn})
	_, err := svc.PublishPendingOnce(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if repo.events[1].Attempts != 0 {
		t.Fatalf("expected 0 attempts burned on parent context cancel, got %d", repo.events[1].Attempts)
	}
}

func TestRetryDelay_ExponentialCap(t *testing.T) {
	base := 2 * time.Second
	maxDelay := 30 * time.Second
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{attempts: 0, want: 2 * time.Second},
		{attempts: 1, want: 4 * time.Second},
		{attempts: 2, want: 8 * time.Second},
		{attempts: 3, want: 16 * time.Second},
		{attempts: 4, want: 30 * time.Second},
		{attempts: 20, want: 30 * time.Second},
	}
	for _, tc := range cases {
		if got := retryDelay(base, maxDelay, tc.attempts); got != tc.want {
			t.Fatalf("retryDelay(attempts=%d) = %s, want %s", tc.attempts, got, tc.want)
		}
	}
}
