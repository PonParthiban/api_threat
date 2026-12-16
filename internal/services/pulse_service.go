
package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
)

const (
	defaultPulseTxTimeout = 30 * time.Second
)

// PulseClient abstracts paginated retrieval of raw OTX pulse pages.
type PulseClient interface {
	GetPulsesPage(ctx context.Context, pageURL string) ([]byte, error)
}

// CollectOptions configures transaction timeouts, page caps, and optional progress hooks for collection.
type CollectOptions struct {
	TxTimeout    time.Duration
	MaxPages     int
	OnPulseSaved func(pulse models.Pulse)
}

// CollectSummary reports counts across all pages processed in a collection run.
type CollectSummary struct {
	TotalAvailable     int
	PagesFetched       int
	PulsesFetched      int
	PulsesInserted     int
	PulsesUpdated      int
	PulsesUnchanged    int
	PulsesDeduplicated int
	PulsesSaved        int
	PulsesFailed       int
	IndicatorsSaved    int
	IndicatorsPruned   int64
}

type seenPulseInfo struct {
	modified    string
	name        string
	description string
	authorName  string
	tlp         string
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

	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}

		response, err := s.fetchAndParsePage(ctx, pageURL)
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

		if response.Next == nil {
			break
		}
		nextURL := strings.TrimSpace(*response.Next)
		if nextURL == "" {
			break
		}
		if opts.MaxPages > 0 && summary.PagesFetched >= opts.MaxPages {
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

func (s *PulseService) fetchAndParsePage(ctx context.Context, pageURL string) (*models.APIResponse, error) {
	data, err := s.client.GetPulsesPage(ctx, pageURL)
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
			modified:    pulse.Modified,
			name:        pulse.Name,
			description: pulse.Description,
			authorName:  pulse.AuthorName,
			tlp:         pulse.TLP,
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
	sameMetadata := prev.name == curr.Name &&
		prev.description == curr.Description &&
		prev.authorName == curr.AuthorName &&
		prev.tlp == curr.TLP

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
			return sameMetadata
		}
	}

	return prev.modified == curr.Modified && sameMetadata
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
