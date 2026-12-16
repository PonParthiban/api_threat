package main

import (
	"errors"
	"testing"

	"alienvault-collector/internal/services"
)

func TestCollectionResultError(t *testing.T) {

	tests := []struct {
		name       string
		summary    services.CollectSummary
		collectErr error
		wantErr    bool
	}{
		{
			name:    "clean full collection exits zero",
			summary: services.CollectSummary{PagesFetched: 3, PulsesSaved: 10},
			wantErr: false,
		},
		{
			name:    "reaching max pages cleanly exits zero",
			summary: services.CollectSummary{PagesFetched: 2, PulsesSaved: 4, PulsesFailed: 0},
			wantErr: false,
		},
		{
			name:       "page 1 fetch failure exits non-zero",
			summary:    services.CollectSummary{PagesFetched: 0},
			collectErr: errors.New("fetch page 1: 503"),
			wantErr:    true,
		},
		{
			name:       "page 2 fetch failure exits non-zero",
			summary:    services.CollectSummary{PagesFetched: 1, PulsesSaved: 2},
			collectErr: errors.New("fetch page 2: 502"),
			wantErr:    true,
		},
		{
			name:       "any pulse save failure exits non-zero",
			summary:    services.CollectSummary{PagesFetched: 2, PulsesSaved: 3, PulsesFailed: 1},
			collectErr: nil,
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := collectionResultError(tc.summary, tc.collectErr)
			if (err != nil) != tc.wantErr {
				t.Fatalf("got err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
