package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// ErrRunInProgress is returned by TriggerOnce when a collection run is already executing.
var ErrRunInProgress = errors.New("collection run already in progress")

// JobFunc executes a single collection cycle within the supplied context.
type JobFunc func(ctx context.Context) error

// Status captures the live and most recent execution state of the scheduler.
type Status struct {
	Running        bool
	RunCount       int64
	LastStartedAt  time.Time
	LastFinishedAt time.Time
	LastDuration   time.Duration
	LastError      string
}

// Scheduler executes a JobFunc immediately on Start and repeatedly on a fixed interval
// without overlapping concurrent runs.
type Scheduler struct {
	interval   time.Duration
	runTimeout time.Duration
	job        JobFunc

	runMu    sync.Mutex
	statusMu sync.RWMutex
	status   Status
}

// New creates a Scheduler that runs job on every interval, bounding each run with runTimeout
// when runTimeout > 0.
func New(interval, runTimeout time.Duration, job JobFunc) (*Scheduler, error) {
	if interval <= 0 {
		return nil, fmt.Errorf("scheduler interval must be > 0, got %s", interval)
	}
	if runTimeout < 0 {
		return nil, fmt.Errorf("scheduler run timeout must be >= 0, got %s", runTimeout)
	}
	if job == nil {
		return nil, errors.New("scheduler job function must not be nil")
	}

	return &Scheduler{
		interval:   interval,
		runTimeout: runTimeout,
		job:        job,
	}, nil
}

// Start runs the job immediately and then on each interval until ctx is canceled.
// Errors from individual runs are logged so transient failures do not stop the schedule.
func (s *Scheduler) Start(ctx context.Context) error {
	if s == nil || s.job == nil || s.interval <= 0 {
		return errors.New("scheduler is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil
	}

	s.runScheduled(ctx)

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if ctx.Err() != nil {
				return nil
			}
			s.runScheduled(ctx)
		}
	}
}

// TriggerOnce executes a single run if none is currently in progress, returning
// ErrRunInProgress otherwise.
func (s *Scheduler) TriggerOnce(ctx context.Context) error {
	if s == nil || s.job == nil {
		return errors.New("scheduler is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.runMu.TryLock() {
		return ErrRunInProgress
	}
	defer s.runMu.Unlock()

	return s.execute(ctx)
}

// Status returns a thread-safe snapshot of the scheduler's execution status.
func (s *Scheduler) Status() Status {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

func (s *Scheduler) runScheduled(ctx context.Context) {
	if !s.runMu.TryLock() {
		log.Println("Skipping scheduled collection: previous run is still in progress")
		return
	}
	defer s.runMu.Unlock()

	if err := s.execute(ctx); err != nil && ctx.Err() == nil {
		log.Printf("Scheduled collection run failed: %v", err)
	}
}

func (s *Scheduler) execute(parentCtx context.Context) error {
	runCtx := parentCtx
	var cancel context.CancelFunc
	if s.runTimeout > 0 {
		runCtx, cancel = context.WithTimeout(parentCtx, s.runTimeout)
		defer cancel()
	}

	startedAt := time.Now().UTC()
	s.statusMu.Lock()
	s.status.Running = true
	s.status.LastStartedAt = startedAt
	s.statusMu.Unlock()

	err := s.job(runCtx)

	finishedAt := time.Now().UTC()
	s.statusMu.Lock()
	s.status.Running = false
	s.status.RunCount++
	s.status.LastFinishedAt = finishedAt
	s.status.LastDuration = finishedAt.Sub(startedAt)
	if err != nil {
		s.status.LastError = err.Error()
	} else {
		s.status.LastError = ""
	}
	s.statusMu.Unlock()

	return err
}
