
package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

const (
	defaultPulseTxTimeout    = 30 * time.Second
	checkpointPersistTimeout = 5 * time.Second
)

// PulseClient abstracts paginated retrieval of raw OTX pulse pages.
type PulseClient interface {
	GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error)
}

// ModifiedSincePulseClient is an optional PulseClient extension supporting modified_since filtering.
type ModifiedSincePulseClient interface {
	GetPulsesPageSince(ctx context.Context, pageURL string, modifiedSince *time.Time) ([]byte, error)
}

// CollectOptions configures transaction timeouts, page caps, incremental filtering,
// and optional progress hooks for collection.
type CollectOptions struct {
	TxTimeout     time.Duration
	MaxPages      int
	ModifiedSince *time.Time
	OnPulseSaved  func(pulse models.Pulse)
}

// CheckpointCollectOptions configures checkpointed incremental collection and run timeouts.
type CheckpointCollectOptions struct {
	Source              string
	Overlap             time.Duration
	InitialRunTimeout   time.Duration
	RunTimeout          time.Duration
	SoftDeleteEnabled   bool
	InitialLookbackDays int
	CollectOptions      CollectOptions
}

// CollectSummary reports counts across all pages processed in a collection run.
type CollectSummary struct {
	TotalAvailable            int
	PagesFetched              int
	PulsesFetched             int
	PulsesInserted            int
	PulsesUpdated             int
	PulsesUnchanged           int
	PulsesDeduplicated        int
	PulsesSaved               int
	PulsesFailed              int
	IndicatorsSaved           int
	IndicatorsPruned          int64
	StoppedEarly              bool
	CheckpointUpdated         bool
	MetadataUnbackfilledCount int
	MetadataUnbackfilledIDs   []string
}

type seenPulseInfo struct {
	modified        string
	name            string
	description     string
	authorName      string
	tlp             string
	indicatorsState string
}

// PulseService orchestrates fetching, parsing, and persisting AlienVault OTX pulses.
type PulseService struct {
	client PulseClient
	repo   repository.PulseRepository
}

// NewPulseService constructs a PulseService with its external client and repository dependencies.
func NewPulseService(client PulseClient, repo repository.PulseRepository) *PulseService {
	return &PulseService{
		client: client,
		repo:   repo,
	}
}

// CollectWithCheckpoint loads the last saved checkpoint (if any), runs either an
// incremental modified_since collection (with overlap) or a full backfill (using
// InitialRunTimeout), and advances the checkpoint only after a fully successful,
// uncapped run with zero failed pulses.
func (s *PulseService) CollectWithCheckpoint(
	ctx context.Context,
	cpRepo repository.CheckpointRepository,
	opts CheckpointCollectOptions,
) (CollectSummary, error) {
	if cpRepo == nil {
		return CollectSummary{}, errors.New("checkpoint repository must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	source := strings.TrimSpace(opts.Source)
	if source == "" {
		source = repository.DefaultCheckpointSource
	}

	cp, err := cpRepo.GetCheckpoint(ctx, source)
	if err != nil {
		return CollectSummary{}, fmt.Errorf("load checkpoint: %w", err)
	}

	runStartedAt := time.Now().UTC()
	collectOpts := opts.CollectOptions
	isFullRun := cp == nil
	backfillAttempted := false
	backfillStore, hasBackfillStore := s.repo.(repository.MetadataBackfillStore)

	if cp == nil {
		if opts.InitialLookbackDays > 0 {
			since := runStartedAt.Add(-time.Duration(opts.InitialLookbackDays) * 24 * time.Hour)
			collectOpts.ModifiedSince = &since
		}
	} else {
		overlap := opts.Overlap
		if overlap < 0 {
			overlap = 0
		}

		if opts.SoftDeleteEnabled && !cp.SoftDeleteEnabled {
			log.Println("SOFT_DELETE_REMOVED_INDICATORS enabled after previous checkpoint; running full collection to sync soft-deletes")
			isFullRun = true
			backfillAttempted = hasBackfillStore && !cp.MetadataBackfilled
		} else if !cp.MetadataBackfilled && hasBackfillStore {
			minModified, pendingCount, err := backfillStore.GetPendingMetadataBackfill(ctx)
			if err != nil {
				return CollectSummary{}, fmt.Errorf("check metadata backfill: %w", err)
			}
			if pendingCount > 0 {
				isFullRun = true
				backfillAttempted = true
				since := cp.LastModifiedSince.Add(-overlap)
				if minModified != nil {
					oldestSince := minModified.Add(-overlap)
					if oldestSince.Before(since) {
						since = oldestSince
					}
				}
				collectOpts.ModifiedSince = &since
				log.Printf("Backfilling metadata for %d stored pulse(s) using modified_since=%s", pendingCount, since.Format(time.RFC3339))
			} else {
				since := cp.LastModifiedSince.Add(-overlap)
				collectOpts.ModifiedSince = &since
			}
		} else {
			since := cp.LastModifiedSince.Add(-overlap)
			collectOpts.ModifiedSince = &since
		}
	}

	runCtx := ctx
	var cancelRun context.CancelFunc
	timeout := opts.RunTimeout
	if isFullRun {
		timeout = opts.InitialRunTimeout
	}
	if timeout > 0 {
		runCtx, cancelRun = context.WithTimeout(ctx, timeout)
		defer cancelRun()
	}

	summary, collectErr := s.CollectPulses(runCtx, collectOpts)
	if collectErr != nil || summary.PulsesFailed > 0 || summary.StoppedEarly {
		return summary, collectErr
	}

	saveCtx, cancelSave := context.WithTimeout(ctx, checkpointPersistTimeout)
	defer cancelSave()

	if backfillAttempted {
		unbackfilledIDs, unbackfilledTotal, err := backfillStore.ListUnbackfilledPulses(saveCtx, 20)
		if err != nil {
			return summary, fmt.Errorf("verify metadata backfill: %w", err)
		}
		summary.MetadataUnbackfilledCount = unbackfilledTotal
		summary.MetadataUnbackfilledIDs = unbackfilledIDs
		if unbackfilledTotal > 0 {
			log.Printf(
				"Warning: metadata backfill could not update %d stored pulse(s) (deleted/unsubscribed upstream or NULL modified): %v",
				unbackfilledTotal,
				unbackfilledIDs,
			)
		}
	}

	if err := cpRepo.SaveCheckpoint(saveCtx, repository.Checkpoint{
		Source:             source,
		LastModifiedSince:  runStartedAt,
		SoftDeleteEnabled:  opts.SoftDeleteEnabled,
		MetadataBackfilled: true,
	}); err != nil {
		return summary, fmt.Errorf("save checkpoint: %w", err)
	}
	summary.CheckpointUpdated = true
	return summary, nil
}

// CollectPulses paginates through all subscribed OTX pulse pages and saves each pulse
// and its indicators atomically, stopping cleanly on context cancellation.
func (s *PulseService) CollectPulses(ctx context.Context, opts CollectOptions) (CollectSummary, error) {
	var summary CollectSummary
	if s == nil || s.client == nil || s.repo == nil {
		return summary, errors.New("pulse service dependencies are not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	txTimeout := opts.TxTimeout
	if txTimeout <= 0 {
		txTimeout = defaultPulseTxTimeout
	}

	visited := make(map[string]struct{})
	seenPulses := make(map[string]seenPulseInfo)
	pageURL := ""
	runStart := time.Now()

	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}

		pageStart := time.Now()
		response, err := s.fetchAndParsePage(ctx, pageURL, opts.ModifiedSince)
		if err != nil {
			return summary, fmt.Errorf("fetch page %d: %w", summary.PagesFetched+1, err)
		}

		summary.PagesFetched++
		if summary.PagesFetched == 1 {
			summary.TotalAvailable = response.Count
		}
		summary.PulsesFetched += len(response.Results)

		if err := s.savePagePulses(ctx, txTimeout, response.Results, seenPulses, &summary, opts.OnPulseSaved); err != nil {
			return summary, err
		}

		log.Printf(
			"Completed page %d (%d pulses) in %s (total elapsed: %s)",
			summary.PagesFetched,
			len(response.Results),
			time.Since(pageStart).Round(time.Millisecond),
			time.Since(runStart).Round(time.Millisecond),
		)

		if response.Next == nil {
			break
		}
		nextURL := strings.TrimSpace(*response.Next)
		if nextURL == "" {
			break
		}
		if opts.MaxPages > 0 && summary.PagesFetched >= opts.MaxPages {
			summary.StoppedEarly = true
			log.Printf("Stopping collection early: reached max pages limit (%d) while more pages remain", opts.MaxPages)
			break
		}
		if _, seen := visited[nextURL]; seen {
			return summary, fmt.Errorf("pagination cycle detected at URL %q", nextURL)
		}
		visited[nextURL] = struct{}{}
		pageURL = nextURL
	}

	return summary, nil
}

func (s *PulseService) fetchAndParsePage(ctx context.Context, pageURL string, modifiedSince *time.Time) (*models.APIResponse, error) {
	var (
		data []byte
		err  error
	)
	if modifiedSince != nil && pageURL == "" {
		msClient, ok := s.client.(ModifiedSincePulseClient)
		if !ok {
			return nil, errors.New("pulse client does not support modified_since filtering")
		}
		data, err = msClient.GetPulsesPageSince(ctx, pageURL, modifiedSince)
	} else {
		data, err = s.client.GetPulsesPage(ctx, pageURL)
	}
	if err != nil {
		return nil, err
	}

	response, err := ParsePulses(data)
	if err != nil {
		return nil, fmt.Errorf("parse pulses response: %w", err)
	}

	return response, nil
}

func (s *PulseService) savePagePulses(
	ctx context.Context,
	txTimeout time.Duration,
	pulses []models.Pulse,
	seenPulses map[string]seenPulseInfo,
	summary *CollectSummary,
	onSaved func(models.Pulse),
) error {
	for _, pulse := range pulses {
		if err := ctx.Err(); err != nil {
			return err
		}

		if prev, seen := seenPulses[pulse.ID]; seen && isDuplicateOrOlderInRun(prev, pulse) {
			summary.PulsesDeduplicated++
			continue
		}

		txCtx, cancel := context.WithTimeout(ctx, txTimeout)
		res, err := s.repo.SavePulseWithResult(txCtx, pulse)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			summary.PulsesFailed++
			log.Printf("Failed to save pulse %s: %v", pulse.ID, err)
			continue
		}

		seenPulses[pulse.ID] = seenPulseInfo{
			modified:        pulse.Modified,
			name:            pulse.Name,
			description:     pulse.Description,
			authorName:      pulse.AuthorName,
			tlp:             pulse.TLP,
			indicatorsState: indicatorsDigest(pulse.Indicators),
		}

		switch res.Outcome {
		case repository.PulseInserted:
			summary.PulsesInserted++
			summary.PulsesSaved++
			summary.IndicatorsSaved += res.IndicatorsProcessed
		case repository.PulseUpdated:
			summary.PulsesUpdated++
			summary.PulsesSaved++
			summary.IndicatorsSaved += res.IndicatorsProcessed
			summary.IndicatorsPruned += res.IndicatorsPruned
		case repository.PulseUnchanged:
			summary.PulsesUnchanged++
		default:
			summary.PulsesSaved++
			summary.IndicatorsSaved += res.IndicatorsProcessed
		}

		if res.Outcome != repository.PulseUnchanged && onSaved != nil {
			onSaved(pulse)
		}
	}

	return nil
}

func isDuplicateOrOlderInRun(prev seenPulseInfo, curr models.Pulse) bool {
	sameContent := prev.name == curr.Name &&
		prev.description == curr.Description &&
		prev.authorName == curr.AuthorName &&
		prev.tlp == curr.TLP &&
		prev.indicatorsState == indicatorsDigest(curr.Indicators)

	if prev.modified != "" && curr.Modified != "" {
		prevTime, okPrev := parseOTXTime(prev.modified)
		currTime, okCurr := parseOTXTime(curr.Modified)
		if okPrev && okCurr {
			if currTime.Before(prevTime) {
				return true
			}
			if currTime.After(prevTime) {
				return false
			}
			return sameContent
		}
	}

	return prev.modified == curr.Modified && sameContent
}

func indicatorsDigest(indicators []models.Indicator) string {
	sorted := make([]models.Indicator, len(indicators))
	copy(sorted, indicators)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	h := sha256.New()
	for _, ind := range sorted {
		_, _ = fmt.Fprintf(h, "%d\x00%s\x00%s\x00%t\n", ind.ID, ind.Indicator, ind.Type, ind.IsActive == 1)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func parseOTXTime(value string) (time.Time, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ParsePulses unmarshals a raw OTX API page payload into an APIResponse.
func ParsePulses(data []byte) (*models.APIResponse, error) {
	var response models.APIResponse

	err := json.Unmarshal(data, &response)
	if err != nil {
		return nil, err
	}

	return &response, nil
}
