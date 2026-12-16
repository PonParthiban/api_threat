package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestNew_Validation(t *testing.T) {
	noop := func(ctx context.Context) error { return nil }

	if _, err := New(0, 0, noop); err == nil {
		t.Fatal("expected error for zero interval")
	}
	if _, err := New(-time.Second, 0, noop); err == nil {
		t.Fatal("expected error for negative interval")
	}
	if _, err := New(time.Second, -time.Second, noop); err == nil {
		t.Fatal("expected error for negative runTimeout")
	}
	if _, err := New(time.Second, 0, nil); err == nil {
		t.Fatal("expected error for nil job")
	}
}

func TestScheduler_RunsImmediatelyAndRepeatsUntilCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var runs atomic.Int32
	sched, err := New(15*time.Millisecond, time.Second, func(runCtx context.Context) error {
		if runs.Add(1) >= 3 {
			cancel()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if got := runs.Load(); got < 3 {
		t.Fatalf("expected at least 3 runs, got %d", got)
	}

	status := sched.Status()
	if status.Running {
		t.Fatal("expected Running=false after Start returns")
	}
	if status.RunCount < 3 {
		t.Fatalf("expected RunCount >= 3, got %d", status.RunCount)
	}
	if status.LastError != "" {
		t.Fatalf("expected empty LastError, got %q", status.LastError)
	}
	if status.LastFinishedAt.IsZero() {
		t.Fatal("expected non-zero LastFinishedAt")
	}
}

func TestScheduler_ContinuesAfterTransientError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var runs atomic.Int32
	sched, err := New(15*time.Millisecond, time.Second, func(runCtx context.Context) error {
		n := runs.Add(1)
		if n == 1 {
			return errors.New("temporary OTX outage")
		}
		if n >= 2 {
			cancel()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if got := runs.Load(); got < 2 {
		t.Fatalf("expected scheduler to continue after run 1 error, got %d runs", got)
	}

	status := sched.Status()
	if status.LastError != "" {
		t.Fatalf("expected LastError cleared after successful run 2, got %q", status.LastError)
	}
}

func TestScheduler_AppliesRunTimeoutWithoutStoppingLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var runs atomic.Int32
	sched, err := New(15*time.Millisecond, 25*time.Millisecond, func(runCtx context.Context) error {
		n := runs.Add(1)
		if n == 1 {
			<-runCtx.Done()
			return runCtx.Err()
		}
		cancel()
		return nil
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if err := sched.Start(ctx); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if got := runs.Load(); got < 2 {
		t.Fatalf("expected run 1 to time out and run 2 to proceed, got %d runs", got)
	}
}

func TestScheduler_StopsPromptlyDuringIdleWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstDone := make(chan struct{})
	sched, err := New(10*time.Second, time.Second, func(runCtx context.Context) error {
		close(firstDone)
		return nil
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- sched.Start(ctx)
	}()

	<-firstDone
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on shutdown, got %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("scheduler did not stop promptly on context cancellation")
	}
}

func TestScheduler_PreventsConcurrentRun(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	sched, err := New(time.Hour, time.Second, func(runCtx context.Context) error {
		close(started)
		<-release
		return nil
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	firstErr := make(chan error, 1)
	go func() {
		firstErr <- sched.TriggerOnce(context.Background())
	}()

	<-started
	if status := sched.Status(); !status.Running {
		t.Fatal("expected Running=true while job is active")
	}

	if err := sched.TriggerOnce(context.Background()); !errors.Is(err, ErrRunInProgress) {
		t.Fatalf("expected ErrRunInProgress, got %v", err)
	}

	close(release)
	if err := <-firstErr; err != nil {
		t.Fatalf("expected first TriggerOnce to succeed, got %v", err)
	}
}
