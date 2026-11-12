package collectors

import (
	"context"
	"fmt"

	"github.com/zenmesh/zen-meerkat/internal/models"
)

// maxFeedResponseBytes bounds feed response bodies (the real feeds are
// single-digit MB; a larger response is hostile or broken — the decode is
// bounded, never unbounded trust in a remote source).
const maxFeedResponseBytes = 64 << 20

// errBodyLimit bounds error-body snippets kept for diagnostics.
const errBodyLimit = 4 << 10

// Collector is the interface for threat intelligence collectors
type Collector interface {
	// Collect fetches threat events from the source
	Collect(ctx context.Context) ([]*models.ThreatEvent, error)

	// Name returns the collector name
	Name() string
}

// Registry manages all collectors
type Registry struct {
	collectors []Collector
}

// NewRegistry creates a new collector registry
func NewRegistry() *Registry {
	return &Registry{
		collectors: make([]Collector, 0),
	}
}

// Register adds a collector to the registry
func (r *Registry) Register(collector Collector) {
	r.collectors = append(r.collectors, collector)
}

// GetAll returns all registered collectors
func (r *Registry) GetAll() []Collector {
	return r.collectors
}

// CollectAll runs all collectors and returns combined events
// Continues even if some collectors fail (graceful degradation)
func (r *Registry) CollectAll(ctx context.Context) ([]*models.ThreatEvent, error) {
	allEvents := make([]*models.ThreatEvent, 0)
	errors := make([]error, 0)

	// If no collectors registered, return empty list (not an error)
	if len(r.collectors) == 0 {
		return allEvents, nil
	}

	for _, collector := range r.collectors {
		events, err := collector.Collect(ctx)
		if err != nil {
			// Log error but continue with other collectors
			errors = append(errors, fmt.Errorf("collector %s failed: %w", collector.Name(), err))
			continue
		}

		allEvents = append(allEvents, events...)
	}

	// Return error only if ALL collectors failed
	if len(errors) == len(r.collectors) {
		return nil, fmt.Errorf("all collectors failed: %v", errors)
	}

	// If some succeeded, return events (partial success)
	return allEvents, nil
}
