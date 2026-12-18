// Copyright 2026 Zen Mesh. Scout quality ownership (UNKNOWN-ZERO / Q2).
//
// FixtureStore is the typed QUALIFICATION fixture store: an honest empty
// plane for the in-process qualifier (the battery accepts the empty-store
// semantics by law — 200 empty arrays and 404-for-unknown are the honest
// classes). It is NOT a production store and carries no data.
package qualify

import (
	"context"

	"github.com/zenmesh/zen-meerkat/internal/api"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

type FixtureStore struct{}

func (FixtureStore) GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error) {
	return []*models.ThreatEvent{}, nil
}

func (FixtureStore) GetByID(ctx context.Context, id string) (*models.ThreatEvent, error) {
	return nil, nil // honest not-found
}

func (FixtureStore) GetByIDs(ctx context.Context, ids []string) (map[string]*models.ThreatEvent, error) {
	return map[string]*models.ThreatEvent{}, nil // honest not-found, batched
}

func (FixtureStore) GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error) {
	return []*models.ThreatEvent{}, nil
}

func (FixtureStore) Search(ctx context.Context, f api.SearchFilter) ([]*models.ThreatEvent, int, error) {
	return []*models.ThreatEvent{}, 0, nil
}

func (FixtureStore) RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error {
	return nil
}

func (FixtureStore) GetCollectorStatus(ctx context.Context) (map[string]interface{}, error) {
	return map[string]interface{}{}, nil
}

func (FixtureStore) Store(ctx context.Context, events []*models.ThreatEvent) error {
	return nil // the fixture store is deliberately stateless
}
