// Copyright 2026 Zen Mesh. All rights reserved.

// Package memory: an in-process ThreatEventStore for local/demo modes
// where there is no Kubernetes API to host the CRD store.
//
// HONESTY LAW: events in this store are LOST ON RESTART and are visible
// only to this process. Anything that needs durable, shareable state
// must run the CRD store (in Kubernetes). main.go refuses to start
// silently: the memory mode is logged loudly at startup.
package memory

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/api"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/storage"
)

// Store is the in-process ThreatEventStore (same contract as the CRD
// store; honest zero-durability).
type Store struct {
	mu      sync.RWMutex
	byID    map[string]*models.ThreatEvent
	runs    []models.CollectorRun
	maxRuns int
}

// New creates the in-process store.
func New() *Store {
	return &Store{byID: make(map[string]*models.ThreatEvent), maxRuns: 500}
}

func (s *Store) snapshotSorted() []*models.ThreatEvent {
	out := make([]*models.ThreatEvent, 0, len(s.byID))
	for _, ev := range s.byID {
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Published.After(out[j].Published)
	})
	return out
}

func (s *Store) GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := s.snapshotSorted()
	if len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func (s *Store) GetByID(ctx context.Context, id string) (*models.ThreatEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ev := s.byID[id]
	if ev == nil {
		return nil, nil // honest not-found (the store contract)
	}
	return ev, nil
}

// GetByIDs resolves the batch in one read-lock pass (never a per-id N+1).
func (s *Store) GetByIDs(ctx context.Context, ids []string) (map[string]*models.ThreatEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*models.ThreatEvent, len(ids))
	for _, id := range ids {
		if ev := s.byID[id]; ev != nil {
			out[id] = ev
		}
	}
	return out, nil
}

func (s *Store) GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := s.snapshotSorted()
	out := make([]*models.ThreatEvent, 0, limit)
	for _, ev := range events {
		if strings.EqualFold(ev.Severity, severity) {
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) Search(ctx context.Context, f storage.SearchFilter) ([]*models.ThreatEvent, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := s.snapshotSorted()
	term := strings.ToLower(f.Term)
	matches := make([]*models.ThreatEvent, 0)
	for _, ev := range events {
		if f.Severity != "" && !strings.EqualFold(ev.Severity, f.Severity) {
			continue
		}
		if f.Source != "" && !strings.EqualFold(ev.Source, f.Source) {
			continue
		}
		if f.IsKEV && !ev.IsKEV {
			continue
		}
		if term != "" {
			hay := strings.ToLower(ev.ID + "\x00" + ev.Title + "\x00" + ev.Description + "\x00" + ev.Source)
			if !strings.Contains(hay, term) {
				continue
			}
		}
		matches = append(matches, ev)
	}
	total := len(matches)
	if f.Offset >= len(matches) {
		return []*models.ThreatEvent{}, total, nil
	}
	matches = matches[f.Offset:]
	if len(matches) > f.Limit {
		matches = matches[:f.Limit]
	}
	return matches, total, nil
}

func (s *Store) RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = append(s.runs, models.CollectorRun{
		CollectorName:   collectorName,
		Status:          status,
		EventsCollected: eventsCollected,
		EventsStored:    eventsStored,
		DurationMs:      durationMs,
		ErrorMessage:    errorMsg,
		Timestamp:       time.Now(),
	})
	if len(s.runs) > s.maxRuns {
		s.runs = s.runs[len(s.runs)-s.maxRuns:]
	}
	return nil
}

func (s *Store) GetCollectorStatus(ctx context.Context) (map[string]interface{}, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cutoff := time.Now().Add(-24 * time.Hour)
	runs := make([]map[string]interface{}, 0)
	severityCounts := make(map[string]int64)
	for i := len(s.runs) - 1; i >= 0; i-- {
		r := s.runs[i]
		if r.Timestamp.Before(cutoff) {
			continue
		}
		runs = append(runs, map[string]interface{}{
			"collector_name":   r.CollectorName,
			"status":           r.Status,
			"events_collected": r.EventsCollected,
			"events_stored":    r.EventsStored,
			"duration_ms":      r.DurationMs,
			"error_message":    r.ErrorMessage,
			"started_at":       r.Timestamp,
			"completed_at":     r.Timestamp,
		})
	}
	for _, ev := range s.byID {
		if ev.IngestedAt.Before(cutoff) {
			continue
		}
		severityCounts[ev.Severity]++
	}
	return map[string]interface{}{
		"runs":            runs,
		"severity_counts": severityCounts,
		"total_runs":      len(runs),
	}, nil
}

// HealthStatus reports the in-process state.
func (s *Store) HealthStatus(ctx context.Context) (*storage.HealthSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cutoff := time.Now().Add(-24 * time.Hour)
	count := int64(0)
	for _, ev := range s.byID {
		if !ev.IngestedAt.Before(cutoff) {
			count++
		}
	}
	var lastPoll time.Time
	if len(s.runs) > 0 {
		lastPoll = s.runs[len(s.runs)-1].Timestamp
	}
	return &storage.HealthSnapshot{
		Status:     "healthy",
		LastPoll:   lastPoll,
		EventCount: count,
	}, nil
}

// Store saves threat events (idempotent upsert by id).
func (s *Store) Store(ctx context.Context, events []*models.ThreatEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range events {
		if ev == nil || strings.TrimSpace(ev.ID) == "" {
			continue
		}
		cp := *ev
		s.byID[ev.ID] = &cp
	}
	return nil
}

// compile-time contract check.
var _ api.ThreatEventStore = (*Store)(nil)
var _ storage.HealthReporter = (*Store)(nil)
