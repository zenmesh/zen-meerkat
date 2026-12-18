// Copyright 2026 Zen Mesh. All rights reserved.

// Package storage defines the storage CONTRACT (the interface shared by
// the API handlers, the KEV/enrichment consumers, and every backend
// implementation) and hosts the backend implementations:
//
//	crdstore — Kubernetes CRD-backed storage (the storage law)
//	memory   — in-process store for fixture/local/demo modes (honest:
//	           events are lost on restart)
package storage

import (
	"context"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/models"
)

// SearchFilter carries validated search parameters (free-text term is a
// data pattern, never command interpretation — implementations escape it
// for their own query languages).
type SearchFilter struct {
	Severity string
	Source   string
	IsKEV    bool
	Term     string
	Limit    int
	Offset   int
}

// ThreatEventStore is the storage contract for threat events.
//
// Contract laws:
//   - GetByID returns (nil, nil) for an unknown id (an honest not-found;
//     transport errors are real errors, never a silent empty result);
//   - Search applies filters IN the backing store (never after a bounded
//     fetch — post-fetch filtering silently misses matches outside the
//     window) and returns the honest global match count;
//   - RecordCollectorRun appends a durable collection-cycle receipt.
type ThreatEventStore interface {
	GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error)
	GetByID(ctx context.Context, id string) (*models.ThreatEvent, error)
	// GetByIDs resolves a batch of ids. LAW: one store round-trip for the
	// whole batch — a per-id loop over GetByID is a client-side N+1 that
	// turns a large enrich request into hundreds of sequential reads
	// (found live: a 782-CVE enrich took >90s in 782 CRD GETs). Absent
	// ids are simply missing from the map (the GetByID honesty, batched).
	GetByIDs(ctx context.Context, ids []string) (map[string]*models.ThreatEvent, error)
	GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error)
	Search(ctx context.Context, f SearchFilter) ([]*models.ThreatEvent, int, error)
	RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error
	GetCollectorStatus(ctx context.Context) (map[string]interface{}, error)
	// Store persists a batch of events (idempotent upsert by event ID).
	Store(ctx context.Context, events []*models.ThreatEvent) error
}

// EventCount is the 24h-window event count reported by HealthStatus.
type EventCount = int64

// HealthSnapshot is what a store reports for /health.
type HealthSnapshot struct {
	Status     string    `json:"status"`
	Collectors []string  `json:"collectors,omitempty"`
	LastPoll   time.Time `json:"last_poll"`
	EventCount int64     `json:"event_count"`
	Timestamp  time.Time `json:"timestamp"`
}

// HealthReporter is an optional capability: backends that can answer
// health questions (durable stores can; the fixture store cannot).
type HealthReporter interface {
	HealthStatus(ctx context.Context) (*HealthSnapshot, error)
}
